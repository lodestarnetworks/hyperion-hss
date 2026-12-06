// Package gsup implements the Osmocom Generic Subscriber Update Protocol
// over IPA, so OsmoMSC and OsmoSGSN can use Hyperion as their HLR for 2G/3G
// circuit- and packet-switched service.
package gsup

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
)

// IPA stream identifiers (libosmocore ipaccess.h).
const (
	ipaProtoCCM  = 0xfe
	ipaProtoOsmo = 0xee
	ipaExtGSUP   = 0x05

	ccmPing   = 0x00
	ccmPong   = 0x01
	ccmIDGet  = 0x04
	ccmIDResp = 0x05
	ccmIDAck  = 0x06

	idTagSerial   = 0x00
	idTagUnitName = 0x01
)

// Message types (values verified against Wireshark's GSUP dissector).
const (
	MsgUpdateLocationReq = 0x04
	MsgUpdateLocationErr = 0x05
	MsgUpdateLocationRes = 0x06
	MsgSendAuthInfoReq   = 0x08
	MsgSendAuthInfoErr   = 0x09
	MsgSendAuthInfoRes   = 0x0a
	MsgAuthFailReport    = 0x0b
	MsgPurgeMSReq        = 0x0c
	MsgPurgeMSErr        = 0x0d
	MsgPurgeMSRes        = 0x0e
	MsgInsertDataReq     = 0x10
	MsgInsertDataErr     = 0x11
	MsgInsertDataRes     = 0x12
	MsgDeleteDataReq     = 0x14
	MsgDeleteDataErr     = 0x15
	MsgDeleteDataRes     = 0x16
	MsgLocationCancelReq = 0x1c
	MsgLocationCancelErr = 0x1d
	MsgLocationCancelRes = 0x1e
	MsgCheckIMEIReq      = 0x30
	MsgCheckIMEIErr      = 0x31
	MsgCheckIMEIRes      = 0x32

	MsgProcSSReq      = 0x20
	MsgProcSSErr      = 0x21
	MsgProcSSRes      = 0x22
	MsgMOForwardSMReq = 0x24
	MsgMOForwardSMErr = 0x25
	MsgMOForwardSMRes = 0x26
	MsgMTForwardSMReq = 0x28
	MsgMTForwardSMErr = 0x29
	MsgMTForwardSMRes = 0x2a
	MsgReadyForSMReq  = 0x2c
	MsgReadyForSMErr  = 0x2d
	MsgReadyForSMRes  = 0x2e

	// Inter-MSC handover over the E interface, routed by Destination Name.
	MsgEPrepareHandoverReq   = 0x34
	MsgEPrepareSubsequentReq = 0x38
	MsgESendEndSignalReq     = 0x3c
	MsgEProcessAccessSignReq = 0x40
	MsgEForwardAccessSignReq = 0x44
	MsgEClose                = 0x47
	MsgEAbort                = 0x4b
	MsgERoutingError         = 0x4e
)

// Message classes (IE 0x0a).
const (
	ClassSubscriberMgmt = 1
	ClassSMS            = 2
	ClassUSSD           = 3
	ClassInterMSC       = 4
)

// Information element tags.
const (
	IEIMSI          = 0x01
	IECause         = 0x02
	IEAuthTuple     = 0x03
	IEPDPInfoCompl  = 0x04
	IEPDPInfo       = 0x05
	IECancelType    = 0x06
	IEFreezePTMSI   = 0x07
	IEMSISDN        = 0x08
	IEHLRNumber     = 0x09
	IEMessageClass  = 0x0a
	IEPDPContextID  = 0x10
	IEPDPType       = 0x11
	IEAPN           = 0x12
	IEPDPQoS        = 0x13
	IEChargingChar  = 0x14
	IERAND          = 0x20
	IESRES          = 0x21
	IEKc            = 0x22
	IEIK            = 0x23
	IECK            = 0x24
	IEAUTN          = 0x25
	IEAUTS          = 0x26
	IERES           = 0x27
	IECNDomain      = 0x28
	IESessionID     = 0x30
	IESessionState  = 0x31
	IESSInfo        = 0x35
	IESMRPMR        = 0x40
	IESMRPDA        = 0x41
	IESMRPOA        = 0x42
	IESMRPUI        = 0x43
	IESMRPCause     = 0x44
	IESMRPMMS       = 0x45
	IESMAlertReason = 0x46
	IESupportedRATs = 0x29
	IECurrentRAT    = 0x2a
	IEIMEI          = 0x50
	IEIMEIResult    = 0x51
	IENumVectorsReq = 0x52
	IESourceName    = 0x60
	IEDestName      = 0x61
	IEANAPDU        = 0x62
	IERRCause       = 0x63
	IEBSSAPCause    = 0x64
	IESMCause       = 0x65
)

// GMM causes (TS 24.008 §10.5.5.14) used in GSUP errors.
const (
	CauseIMSIUnknown       = 0x02
	CauseIllegalMS         = 0x03
	CauseGPRSNotAllowed    = 0x07
	CausePLMNNotAllowed    = 0x0b
	CauseRoamingNotAllowed = 0x0d
	CauseNetFail           = 0x11
	CauseMACFail           = 0x14
	CauseSyncFail          = 0x15
	CauseCongestion        = 0x16
	CauseMsgTypeNotImpl    = 0x61
	CauseProtoErrUnspec    = 0x6f
)

// CN domains.
const (
	DomainPS = 1
	DomainCS = 2
)

// IE is one tag-length-value element.
type IE struct {
	Tag   byte
	Value []byte
}

// Message is a GSUP message.
type Message struct {
	Type byte
	IEs  []IE
}

// Add appends an IE; nil values are skipped unless the tag is a flag.
func (m *Message) Add(tag byte, v []byte) *Message {
	m.IEs = append(m.IEs, IE{tag, v})
	return m
}

// Get returns the first value for tag.
func (m *Message) Get(tag byte) []byte {
	for _, ie := range m.IEs {
		if ie.Tag == tag {
			return ie.Value
		}
	}
	return nil
}

// Has reports whether tag is present.
func (m *Message) Has(tag byte) bool {
	for _, ie := range m.IEs {
		if ie.Tag == tag {
			return true
		}
	}
	return false
}

// Encode serialises the message body (without IPA framing).
func (m *Message) Encode() ([]byte, error) {
	b := []byte{m.Type}
	for _, ie := range m.IEs {
		if len(ie.Value) > 255 {
			return nil, fmt.Errorf("gsup: IE 0x%02x too long", ie.Tag)
		}
		b = append(b, ie.Tag, byte(len(ie.Value)))
		b = append(b, ie.Value...)
	}
	return b, nil
}

// EncodeIEs serialises nested IEs (auth tuples, PDP info).
func EncodeIEs(ies ...IE) []byte {
	var b []byte
	for _, ie := range ies {
		b = append(b, ie.Tag, byte(len(ie.Value)))
		b = append(b, ie.Value...)
	}
	return b
}

// Decode parses a GSUP message body.
func Decode(b []byte) (*Message, error) {
	if len(b) < 1 {
		return nil, errors.New("gsup: empty message")
	}
	m := &Message{Type: b[0]}
	ies, err := DecodeIEs(b[1:])
	m.IEs = ies
	return m, err
}

// DecodeIEs parses a sequence of TLVs.
func DecodeIEs(b []byte) ([]IE, error) {
	var out []IE
	for len(b) > 0 {
		if len(b) < 2 || int(b[1]) > len(b)-2 {
			return out, errors.New("gsup: truncated IE")
		}
		out = append(out, IE{b[0], b[2 : 2+int(b[1])]})
		b = b[2+int(b[1]):]
	}
	return out, nil
}

// EncodeBCD encodes digits as TBCD with an F filler.
func EncodeBCD(digits string) []byte {
	out := make([]byte, (len(digits)+1)/2)
	for i := range out {
		lo := digits[2*i] - '0'
		hi := byte(0xf)
		if 2*i+1 < len(digits) {
			hi = digits[2*i+1] - '0'
		}
		out[i] = hi<<4 | lo&0xf
	}
	return out
}

// DecodeBCD decodes TBCD digits until the F filler.
func DecodeBCD(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		for _, n := range []byte{c & 0xf, c >> 4} {
			if n > 9 {
				return sb.String()
			}
			sb.WriteByte('0' + n)
		}
	}
	return sb.String()
}

// EncodeLVBCD encodes a number as libosmocore's gsm48_encode_bcd_number with
// no header: a length octet followed by TBCD digits (MSISDN, IMEI IEs).
func EncodeLVBCD(digits string) []byte {
	b := EncodeBCD(digits)
	return append([]byte{byte(len(b))}, b...)
}

// DecodeLVBCD reverses EncodeLVBCD, tolerating a value without the length octet.
func DecodeLVBCD(b []byte) string {
	if len(b) > 1 && int(b[0]) == len(b)-1 {
		return DecodeBCD(b[1:])
	}
	return DecodeBCD(b)
}

// EncodeAPN encodes an APN in DNS label form (TS 23.003 §9.1).
func EncodeAPN(apn string) []byte {
	var b []byte
	for _, l := range strings.Split(apn, ".") {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return b
}

// readFrame reads one IPA frame and returns its protocol byte and payload.
func readFrame(r io.Reader) (byte, []byte, error) {
	var hdr [3]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:2]))
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return 0, nil, err
	}
	return hdr[2], buf, nil
}

func frame(proto byte, payload []byte) []byte {
	b := make([]byte, 3, 3+len(payload))
	binary.BigEndian.PutUint16(b, uint16(len(payload)))
	b[2] = proto
	return append(b, payload...)
}

// parseIDResp extracts the identity tags of an IPA CCM ID_RESP payload
// (after the message type). libosmocore writes 16-bit element lengths; some
// implementations use 8-bit lengths, so both are accepted.
func parseIDResp(b []byte) map[byte]string {
	try := func(wide bool) (map[byte]string, bool) {
		out := map[byte]string{}
		p := b
		for len(p) > 0 {
			var l int
			if wide {
				if len(p) < 3 {
					return nil, false
				}
				l = int(binary.BigEndian.Uint16(p[:2]))
				p = p[2:]
			} else {
				if len(p) < 2 {
					return nil, false
				}
				l = int(p[0])
				p = p[1:]
			}
			if l < 1 || l > len(p) {
				return nil, false
			}
			out[p[0]] = strings.TrimRight(string(p[1:l]), "\x00")
			p = p[l:]
		}
		return out, true
	}
	if m, ok := try(true); ok && len(m) > 0 {
		return m
	}
	m, _ := try(false)
	if m == nil {
		m = map[byte]string{}
	}
	return m
}
