package gsup

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestBCDAndAPN(t *testing.T) {
	if got := hex.EncodeToString(EncodeBCD("999700000000001")); got != "99790000000000f1" {
		t.Fatalf("EncodeBCD = %s", got)
	}
	if s := DecodeBCD(EncodeBCD("447700900001")); s != "447700900001" {
		t.Fatalf("round trip = %s", s)
	}
	lv := EncodeLVBCD("447700900001")
	if lv[0] != 6 || DecodeLVBCD(lv) != "447700900001" {
		t.Fatalf("LV BCD = %x", lv)
	}
	if DecodeLVBCD(EncodeBCD("00101004000002")) != "00101004000002" {
		t.Fatal("LV BCD should accept a bare TBCD value")
	}
	if a := EncodeAPN("internet.mnc070.mcc999.gprs"); DecodeAPN(a) != "internet.mnc070.mcc999.gprs" || a[0] != 8 {
		t.Fatalf("APN = %x", a)
	}
	if MsgName(MsgSendAuthInfoRes) != "SendAuthInfo-Result" || MsgName(MsgAuthFailReport) != "AuthFailReport" || !IsRequest(MsgAuthFailReport) {
		t.Fatal("message naming")
	}
}

func TestParseIDResp(t *testing.T) {
	// libosmocore: 16-bit length covering tag, value and NUL.
	wide := []byte{0x00, 0x0a, idTagSerial}
	wide = append(wide, "MSC-TEST\x00"...)
	wide = append(wide, 0x00, 0x06, idTagUnitName)
	wide = append(wide, "MSC0\x00"...)
	ids := parseIDResp(wide)
	if ids[idTagSerial] != "MSC-TEST" || ids[idTagUnitName] != "MSC0" {
		t.Fatalf("wide = %q", ids)
	}
	narrow := append([]byte{0x05, idTagUnitName}, "SGSN"...)
	if ids := parseIDResp(narrow); ids[idTagUnitName] != "SGSN" {
		t.Fatalf("narrow = %q", ids)
	}
	if ids := parseIDResp([]byte{0x00}); len(ids) != 0 {
		t.Fatalf("garbage = %q", ids)
	}
}

func TestPDPInfoCompleteIsAFlag(t *testing.T) {
	b, err := (&Message{Type: MsgInsertDataReq}).Add(IEPDPInfoCompl, nil).Encode()
	if err != nil || !bytes.Equal(b, []byte{MsgInsertDataReq, IEPDPInfoCompl, 0}) {
		t.Fatalf("PDP-Info-Complete = %x, want a zero-length IE as libosmocore sends", b)
	}
}

func TestDecodeRejectsTruncatedIE(t *testing.T) {
	if _, err := Decode([]byte{MsgSendAuthInfoReq, IEIMSI, 8, 0x99}); err == nil {
		t.Fatal("truncated IE accepted")
	}
}

// smsSubmit is an SMS-SUBMIT TPDU ("hi" to 447700900002) and smsDeliver
// the matching SMS-DELIVER from 447700900001 (TS 23.040).
var (
	smsSubmit  = mustHex("01070c914477000900200000" + "02e834")
	smsDeliver = mustHex("040c91447700090010" + "0000" + "62213021430000" + "02e834")
)

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// sampleMessages exercises every IE the HLR emits.
func sampleMessages() []*Message {
	imsi := EncodeBCD("999700000000001")
	tuple := EncodeIEs(IE{IERAND, bytes.Repeat([]byte{0x11}, 16)}, IE{IESRES, []byte{1, 2, 3, 4}}, IE{IEKc, bytes.Repeat([]byte{0x22}, 8)},
		IE{IEIK, bytes.Repeat([]byte{0x33}, 16)}, IE{IECK, bytes.Repeat([]byte{0x44}, 16)}, IE{IEAUTN, bytes.Repeat([]byte{0x55}, 16)},
		IE{IERES, bytes.Repeat([]byte{0x66}, 8)})
	pdp := EncodeIEs(IE{IEPDPContextID, []byte{1}}, IE{IEPDPType, []byte{0xf1, 0x21}}, IE{IEAPN, EncodeAPN("internet")},
		IE{IEChargingChar, []byte{0x08, 0x00}})
	return []*Message{
		(&Message{Type: MsgSendAuthInfoRes}).Add(IEIMSI, imsi).Add(IEAuthTuple, tuple),
		// PDP-Info-Complete is a zero-length flag in libosmocore, which
		// Wireshark's dissector mis-reports as malformed, so it is
		// covered by TestPDPInfoCompleteIsAFlag instead.
		(&Message{Type: MsgInsertDataReq}).Add(IEIMSI, imsi).Add(IEMSISDN, EncodeLVBCD("447700900001")).Add(IECNDomain, []byte{DomainPS}).
			Add(IEPDPInfo, pdp),
		(&Message{Type: MsgUpdateLocationRes}).Add(IEIMSI, imsi).Add(IESourceName, []byte("HLR-HYPERION")).Add(IEDestName, []byte("MSC-TEST")),
		(&Message{Type: MsgLocationCancelReq}).Add(IEIMSI, imsi).Add(IECNDomain, []byte{DomainCS}).Add(IECancelType, []byte{1}),
		(&Message{Type: MsgCheckIMEIRes}).Add(IEIMSI, imsi).Add(IEIMEIResult, []byte{1}),
		(&Message{Type: MsgSendAuthInfoErr}).Add(IEIMSI, EncodeBCD("001010000000009")).Add(IECause, []byte{CauseIMSIUnknown}),
		(&Message{Type: MsgProcSSRes}).Add(IEIMSI, imsi).Add(IESessionID, []byte{0, 0, 0, 7}).Add(IESessionState, []byte{SessionEnd}).
			Add(IESSInfo, USSDResult(1, OpProcessUSSRequest, "Your number is +447700900001")).Add(IEMessageClass, []byte{ClassUSSD}),
		(&Message{Type: MsgProcSSReq}).Add(IEIMSI, imsi).Add(IESessionID, []byte{0, 0, 0, 8}).Add(IESessionState, []byte{SessionContinue}).
			Add(IESSInfo, USSDInvoke(3, OpUSSRequest, "1 Balance\n2 Top up {€}")),
		(&Message{Type: MsgProcSSRes}).Add(IEIMSI, imsi).Add(IESessionID, []byte{0, 0, 0, 9}).Add(IESessionState, []byte{SessionEnd}).
			Add(IESSInfo, ReturnError(1, ErrUnexpectedDataValue)),
		(&Message{Type: MsgProcSSRes}).Add(IEIMSI, imsi).Add(IESessionID, []byte{0, 0, 0, 10}).Add(IESessionState, []byte{SessionEnd}).
			Add(IESSInfo, USSDResult(2, OpProcessUSSRequest, "Привет")),
		(&Message{Type: MsgMOForwardSMReq}).Add(IEIMSI, imsi).Add(IESMRPMR, []byte{7}).Add(IESMRPDA, EncodeODA(ODASMSC, "447700900999")).
			Add(IESMRPOA, EncodeODA(ODAMSISDN, "447700900001")).Add(IESMRPUI, smsSubmit).Add(IEMessageClass, []byte{ClassSMS}).
			Add(IESourceName, nameIE("MSC-TEST")).Add(IEDestName, nameIE("SMSC-1")),
		(&Message{Type: MsgMTForwardSMErr}).Add(IEIMSI, imsi).Add(IESMRPMR, []byte{3}).Add(IESMRPCause, []byte{RPDestinationOutOfOrder}),
		(&Message{Type: MsgMTForwardSMReq}).Add(IEIMSI, imsi).Add(IESMRPMR, []byte{4}).Add(IESMRPDA, EncodeODA(ODAIMSI, "999700000000001")).
			Add(IESMRPOA, EncodeODA(ODASMSC, "447700900999")).Add(IESMRPUI, smsDeliver).Add(IESMRPMMS, []byte{1}),
		(&Message{Type: MsgReadyForSMReq}).Add(IEIMSI, imsi).Add(IESMRPMR, []byte{0}).Add(IESMAlertReason, []byte{1}),
		(&Message{Type: MsgERoutingError}).Add(IEIMSI, imsi).Add(IEMessageClass, []byte{ClassInterMSC}).
			Add(IESourceName, nameIE("HLR-HYPERION")).Add(IEDestName, nameIE("MSC-TEST")),
	}
}

func TestUSSDCodec(t *testing.T) {
	if dcs, b := EncodeUSSD("*#100#"); dcs != 0x0f || hex.EncodeToString(b) != "aa510c061b01" {
		t.Fatalf("*#100# = %02x %x", dcs, b)
	}
	for _, text := range []string{"", "a", "1234567", "12345678", "Line 1\nLine 2 [x] {y} ~ | ^ € \\", "ends with CR\r", "Привет", "Grüße @ £5"} {
		dcs, b := EncodeUSSD(text)
		if got := DecodeUSSD(dcs, b); got != text {
			t.Errorf("round trip %q (dcs %02x) = %q", text, dcs, got)
		}
	}
	// Seven septets leave seven spare bits, which are padded with CR.
	if b := Pack7([]byte("1234567")); len(b) != 7 || b[6]>>1 != '\r' {
		t.Fatalf("CR padding = %x", b)
	}
	inv := USSDInvoke(5, OpUSSRequest, "Menu")
	comps, err := ParseComponents(inv)
	if err != nil || len(comps) != 1 || comps[0].Type != CompInvoke || comps[0].InvokeID != 5 || comps[0].OpCode != OpUSSRequest || comps[0].Text() != "Menu" {
		t.Fatalf("invoke = %+v %v", comps, err)
	}
	rr, _ := ParseComponents(USSDResult(2, OpProcessUSSRequest, "Done"))
	if rr[0].Type != CompReturnResult || rr[0].InvokeID != 2 || rr[0].OpCode != OpProcessUSSRequest || rr[0].Text() != "Done" {
		t.Fatalf("result = %+v", rr)
	}
	re, _ := ParseComponents(ReturnError(9, ErrSystemFailure))
	if re[0].Type != CompReturnError || re[0].InvokeID != 9 || re[0].ErrorCode != ErrSystemFailure {
		t.Fatalf("error = %+v", re)
	}
	// The component an OsmoMSC forwards for *#100#, as Wireshark decodes it.
	raw, _ := hex.DecodeString("a11302010102013b300b04010f0406aa510c061b01")
	c, err := ParseComponents(raw)
	if err != nil || c[0].Text() != "*#100#" || c[0].OpCode != OpProcessUSSRequest {
		t.Fatalf("osmo component = %+v %v", c, err)
	}
	if ssSummary(raw) != "invoke processUnstructuredSS-Request («redacted», 6 octets)" {
		t.Fatalf("trace summary = %q", ssSummary(raw))
	}
	if typ, d := DecodeODA(EncodeODA(ODASMSC, "447700900999")); typ != ODASMSC || d != "447700900999" {
		t.Fatalf("ODA = %d %s", typ, d)
	}
}

// TestWiresharkDecodes checks the encoding against Wireshark's independent
// GSUP dissector when tshark and text2pcap are installed.
func TestWiresharkDecodes(t *testing.T) {
	if _, err := exec.LookPath("tshark"); err != nil {
		t.Skip("tshark not installed")
	}
	if _, err := exec.LookPath("text2pcap"); err != nil {
		t.Skip("text2pcap not installed")
	}
	var dump strings.Builder
	for _, m := range sampleMessages() {
		b, err := m.Encode()
		if err != nil {
			t.Fatal(err)
		}
		f := frame(ipaProtoOsmo, append([]byte{ipaExtGSUP}, b...))
		fmt.Fprintf(&dump, "000000 %s\n\n", strings.TrimSpace(fmt.Sprintf("% x", f)))
	}
	dir := t.TempDir()
	in, pcap := filepath.Join(dir, "gsup.txt"), filepath.Join(dir, "gsup.pcap")
	if err := os.WriteFile(in, []byte(dump.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("text2pcap", "-q", "-T", "4222,40000", in, pcap).CombinedOutput(); err != nil {
		t.Fatalf("text2pcap: %v %s", err, out)
	}
	out, err := exec.Command("tshark", "-r", pcap, "-d", "tcp.port==4222,gsm_ipa", "-V").CombinedOutput()
	if err != nil {
		t.Fatalf("tshark: %v %s", err, out)
	}
	text := string(out)
	if os.Getenv("GSUP_DUMP") != "" {
		t.Log(text)
	}
	for _, bad := range []string{"Malformed", "Expert Info (Error", "Invalid Information Element Length"} {
		if strings.Contains(text, bad) {
			t.Fatalf("Wireshark reports %q:\n%s", bad, text)
		}
	}
	for _, want := range []string{
		"Message Type: SendAuthInfo Result (10)", "IMSI: 999700000000001", "RES: 6666666666666666",
		"Message Type: InsertSubscriberData Request (16)", "447700900001", "APN: internet", "PDP Context ID: 1",
		"Message Type: UpdateLocation Result (6)", "Destination Name (Text): MSC-TEST",
		"USSD String: Your number is +447700900001", "localValue: unstructuredSS-Request (60)", "localValue: unexpectedDataValue (36)",
		"USSD String: Привет", "Address Type: SMSC Address (3)", "Address Type: MSISDN (2)", "Address Type: IMSI (1)",
		"SM Alert Reason: MS Present (1)", "Message Type: E Routing Error (78)", "TP-User-Data", "Message Type: MO-forwardSM Request (36)",
		"Message Type: LocationCancel Request (28)", "Cancel Type: Withdraw (1)", "CN Domain Indicator: CS (2)",
		"IMEI Check Result: NACK (1)", "Cause: 0x02", "SRES: 01020304", "E.164 number (MSISDN): 447700900001",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("Wireshark output lacks %q", want)
		}
	}
	if t.Failed() {
		t.Log(text)
	}
}
