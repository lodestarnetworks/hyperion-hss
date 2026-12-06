package gsup

import (
	"encoding/hex"
	"fmt"
	"strings"

	"lodestarnetworks.co.uk/hyperion/internal/trace"
)

var msgNames = map[byte]string{
	MsgUpdateLocationReq: "UpdateLocation", MsgSendAuthInfoReq: "SendAuthInfo", MsgPurgeMSReq: "PurgeMS",
	MsgInsertDataReq: "InsertSubscriberData", MsgDeleteDataReq: "DeleteSubscriberData",
	MsgLocationCancelReq: "LocationCancel", MsgCheckIMEIReq: "CheckIMEI",
	MsgProcSSReq: "ProcessSS", MsgMOForwardSMReq: "MO-ForwardSM", MsgMTForwardSMReq: "MT-ForwardSM", MsgReadyForSMReq: "ReadyForSM",
	MsgEPrepareHandoverReq: "E-PrepareHandover", MsgEPrepareSubsequentReq: "E-PrepareSubsequentHandover",
	MsgESendEndSignalReq: "E-SendEndSignal", MsgEProcessAccessSignReq: "E-ProcessAccessSignalling",
	MsgEForwardAccessSignReq: "E-ForwardAccessSignalling",
}

// MsgName names a message type, e.g. "SendAuthInfo-Result".
func MsgName(t byte) string {
	switch t {
	case MsgAuthFailReport:
		return "AuthFailReport"
	case MsgEClose:
		return "E-Close"
	case MsgEAbort:
		return "E-Abort"
	case MsgERoutingError:
		return "E-RoutingError"
	}
	n, ok := msgNames[t&^0x03]
	if !ok {
		return fmt.Sprintf("GSUP-0x%02x", t)
	}
	return n + [...]string{"-Request", "-Error", "-Result", "-0x03"}[t&0x03]
}

// IsRequest reports whether t is a request (or the unacknowledged AuthFailReport).
func IsRequest(t byte) bool {
	switch t {
	case MsgAuthFailReport:
		return true
	case MsgEClose, MsgEAbort, MsgERoutingError:
		return false
	}
	return t&0x03 == 0
}

var ieNames = map[byte]string{
	IEIMSI: "IMSI", IECause: "Cause", IEAuthTuple: "Auth-Tuple", IEPDPInfoCompl: "PDP-Info-Complete", IEPDPInfo: "PDP-Info",
	IECancelType: "Cancel-Type", IEFreezePTMSI: "Freeze-P-TMSI", IEMSISDN: "MSISDN", IEHLRNumber: "HLR-Number",
	IEMessageClass: "Message-Class", IEPDPContextID: "PDP-Context-ID", IEPDPType: "PDP-Type", IEAPN: "APN", IEPDPQoS: "QoS",
	IEChargingChar: "Charging-Characteristics", IERAND: "RAND", IESRES: "SRES", IEKc: "Kc", IEIK: "IK", IECK: "CK",
	IEAUTN: "AUTN", IEAUTS: "AUTS", IERES: "RES", IECNDomain: "CN-Domain", IESessionID: "Session-ID",
	IESessionState: "Session-State", IEIMEI: "IMEI", IEIMEIResult: "IMEI-Check-Result", IENumVectorsReq: "Num-Vectors-Req",
	IESourceName: "Source-Name", IEDestName: "Destination-Name", IESSInfo: "SS-Info", IESMRPMR: "SM-RP-MR",
	IESMRPDA: "SM-RP-DA", IESMRPOA: "SM-RP-OA", IESMRPUI: "SM-RP-UI", IESMRPCause: "SM-RP-Cause", IESMRPMMS: "SM-RP-MMS",
	IESMAlertReason: "SM-Alert-Reason", IESupportedRATs: "Supported-RAT-Types", IECurrentRAT: "Current-RAT-Type",
	IEANAPDU: "AN-APDU", IERRCause: "RR-Cause", IEBSSAPCause: "BSSAP-Cause", IESMCause: "Session-Management-Cause",
}

var compNames = map[byte]string{CompInvoke: "invoke", CompReturnResult: "returnResult", CompReturnError: "returnError", CompReject: "reject"}
var opNames = map[int]string{OpProcessUSSRequest: "processUnstructuredSS-Request", OpUSSRequest: "unstructuredSS-Request", OpUSSNotify: "unstructuredSS-Notify"}

// ssSummary describes USSD components without their text, which can carry
// PINs for payment services.
func ssSummary(b []byte) string {
	comps, err := ParseComponents(b)
	if err != nil {
		return hex.EncodeToString(b)
	}
	var parts []string
	for _, c := range comps {
		p := compNames[c.Type]
		if op := opNames[c.OpCode]; op != "" {
			p += " " + op
		}
		if c.Type == CompReturnError {
			p += fmt.Sprintf(" error %d", c.ErrorCode)
		}
		if c.HasUSSD {
			p += fmt.Sprintf(" («redacted», %d octets)", len(c.USSD))
		}
		parts = append(parts, p)
	}
	return strings.Join(parts, ", ")
}

// secretIEs never reach the trace buffer.
var secretIEs = map[byte]bool{IESRES: true, IEKc: true, IEIK: true, IECK: true, IERES: true}

var causeNames = map[byte]string{
	CauseIMSIUnknown: "IMSI unknown in HLR", CauseIllegalMS: "illegal MS", CauseGPRSNotAllowed: "GPRS services not allowed",
	CausePLMNNotAllowed: "PLMN not allowed", CauseRoamingNotAllowed: "roaming not allowed in this location area",
	CauseNetFail: "network failure", CauseMACFail: "MAC failure", CauseSyncFail: "synch failure", CauseCongestion: "congestion",
	CauseMsgTypeNotImpl: "message type not implemented", CauseProtoErrUnspec: "protocol error, unspecified",
}

// DecodeAPN reverses EncodeAPN.
func DecodeAPN(b []byte) string {
	var labels []string
	for len(b) > 0 {
		n := int(b[0])
		if n+1 > len(b) {
			break
		}
		labels = append(labels, string(b[1:1+n]))
		b = b[1+n:]
	}
	return strings.Join(labels, ".")
}

func ieNodes(ies []IE) []*trace.Node {
	out := make([]*trace.Node, 0, len(ies))
	for _, ie := range ies {
		n := &trace.Node{Name: ieNames[ie.Tag], Code: uint32(ie.Tag)}
		if n.Name == "" {
			n.Name = fmt.Sprintf("IE-0x%02x", ie.Tag)
		}
		switch {
		case secretIEs[ie.Tag]:
			n.Value = "«redacted»"
		case ie.Tag == IEAuthTuple || ie.Tag == IEPDPInfo:
			if sub, err := DecodeIEs(ie.Value); err == nil {
				n.Children = ieNodes(sub)
			}
		case ie.Tag == IEIMSI:
			n.Value = DecodeBCD(ie.Value)
		case ie.Tag == IESSInfo:
			n.Value = ssSummary(ie.Value)
		case ie.Tag == IESMRPUI:
			n.Value = fmt.Sprintf("«redacted», %d octets", len(ie.Value))
		case ie.Tag == IESMRPDA || ie.Tag == IESMRPOA:
			t, d := DecodeODA(ie.Value)
			n.Value = map[byte]string{ODAIMSI: "IMSI ", ODAMSISDN: "MSISDN ", ODASMSC: "SMSC "}[t] + d
		case ie.Tag == IESessionState && len(ie.Value) == 1:
			n.Value = map[byte]string{0: "none", 1: "begin", 2: "continue", 3: "end"}[ie.Value[0]]
		case ie.Tag == IEMessageClass && len(ie.Value) == 1:
			n.Value = map[byte]string{1: "subscriber management", 2: "SMS", 3: "USSD", 4: "inter-MSC"}[ie.Value[0]]
		case ie.Tag == IEANAPDU:
			n.Value = fmt.Sprintf("%d octets", len(ie.Value))
		case ie.Tag == IEMSISDN || ie.Tag == IEIMEI || ie.Tag == IEHLRNumber:
			n.Value = DecodeLVBCD(ie.Value)
		case ie.Tag == IEAPN:
			n.Value = DecodeAPN(ie.Value)
		case ie.Tag == IESourceName || ie.Tag == IEDestName:
			n.Value = strings.TrimRight(string(ie.Value), "\x00")
		case ie.Tag == IECNDomain && len(ie.Value) == 1:
			n.Value = map[byte]string{DomainPS: "PS", DomainCS: "CS"}[ie.Value[0]]
		case ie.Tag == IECause && len(ie.Value) == 1:
			n.Value = fmt.Sprintf("%d (%s)", ie.Value[0], causeNames[ie.Value[0]])
		case ie.Tag == IEIMEIResult && len(ie.Value) == 1:
			n.Value = map[byte]string{0: "ACK", 1: "NACK"}[ie.Value[0]]
		case ie.Tag == IECancelType && len(ie.Value) == 1:
			n.Value = map[byte]string{0: "update", 1: "withdraw"}[ie.Value[0]]
		case ie.Tag == IEPDPInfoCompl || ie.Tag == IEFreezePTMSI:
		case len(ie.Value) == 1:
			n.Value = fmt.Sprint(ie.Value[0])
		default:
			n.Value = hex.EncodeToString(ie.Value)
		}
		out = append(out, n)
	}
	return out
}

func traceEntry(peer string, m *Message) *trace.Entry {
	e := &trace.Entry{Peer: peer, App: "GSUP", Command: MsgName(m.Type), Request: IsRequest(m.Type),
		User: DecodeBCD(m.Get(IEIMSI)), AVPs: ieNodes(m.IEs)}
	if c := m.Get(IECause); len(c) == 1 {
		e.Result = uint32(c[0])
	}
	return e
}
