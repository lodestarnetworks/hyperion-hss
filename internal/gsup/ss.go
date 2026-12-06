package gsup

import (
	"errors"
	"strings"
	"unicode/utf16"
)

// GSM 04.80 / TS 24.080 component types carried in the GSUP Supplementary
// Service Info IE (the value of the Facility IE, without its IEI and length).
const (
	CompInvoke       = 0xa1
	CompReturnResult = 0xa2
	CompReturnError  = 0xa3
	CompReject       = 0xa4
)

// USSD operation codes (TS 29.002 §17.6.4).
const (
	OpProcessUSSRequest = 59 // processUnstructuredSS-Request (MS initiated)
	OpUSSRequest        = 60 // unstructuredSS-Request (network asks the user)
	OpUSSNotify         = 61 // unstructuredSS-Notify
)

// MAP error codes used in USSD ReturnError components.
const (
	ErrUnknownSubscriber   = 1
	ErrCallBarred          = 13
	ErrSystemFailure       = 34
	ErrDataMissing         = 35
	ErrUnexpectedDataValue = 36
	ErrUnknownAlphabet     = 71
	ErrUSSDBusy            = 72
)

// Session states.
const (
	SessionNone     = 0
	SessionBegin    = 1
	SessionContinue = 2
	SessionEnd      = 3
)

// Component is one decoded GSM 04.80 component.
type Component struct {
	Type      byte
	InvokeID  int
	OpCode    int // -1 when absent (ReturnResult without a result)
	ErrorCode int
	DCS       byte
	USSD      []byte // raw ussd-String octets
	HasUSSD   bool
}

// Text decodes the USSD string according to its data coding scheme.
func (c *Component) Text() string { return DecodeUSSD(c.DCS, c.USSD) }

type tlv struct {
	tag byte
	val []byte
}

func berLen(b []byte) (int, int, error) {
	if len(b) == 0 {
		return 0, 0, errors.New("ber: truncated length")
	}
	if b[0] < 0x80 {
		return int(b[0]), 1, nil
	}
	n := int(b[0] & 0x7f)
	if n == 0 || n > 2 || len(b) < 1+n {
		return 0, 0, errors.New("ber: unsupported length")
	}
	l := 0
	for _, x := range b[1 : 1+n] {
		l = l<<8 | int(x)
	}
	return l, 1 + n, nil
}

func berItems(b []byte) ([]tlv, error) {
	var out []tlv
	for len(b) > 0 {
		if len(b) < 2 {
			return out, errors.New("ber: truncated element")
		}
		l, n, err := berLen(b[1:])
		if err != nil {
			return out, err
		}
		if 1+n+l > len(b) {
			return out, errors.New("ber: element overruns buffer")
		}
		out = append(out, tlv{b[0], b[1+n : 1+n+l]})
		b = b[1+n+l:]
	}
	return out, nil
}

func berInt(v []byte) int {
	if len(v) == 0 {
		return 0
	}
	n := int(int8(v[0]))
	for _, x := range v[1:] {
		n = n<<8 | int(x)
	}
	return n
}

func berTLV(tag byte, v []byte) []byte {
	l := len(v)
	var hdr []byte
	switch {
	case l < 0x80:
		hdr = []byte{tag, byte(l)}
	case l < 0x100:
		hdr = []byte{tag, 0x81, byte(l)}
	default:
		hdr = []byte{tag, 0x82, byte(l >> 8), byte(l)}
	}
	return append(hdr, v...)
}

func berIntTLV(tag byte, n int) []byte { return berTLV(tag, []byte{byte(int8(n))}) }

// parseUSSDArg reads USSD-Arg / USSD-Res: SEQUENCE { dcs OCTET STRING,
// ussd-String OCTET STRING, ... }.
func parseUSSDArg(c *Component, seq []byte) {
	items, _ := berItems(seq)
	var octets [][]byte
	for _, it := range items {
		if it.tag == 0x04 {
			octets = append(octets, it.val)
		}
	}
	if len(octets) >= 2 && len(octets[0]) == 1 {
		c.DCS, c.USSD, c.HasUSSD = octets[0][0], octets[1], true
	}
}

// ParseComponents decodes the components of a Facility IE value.
func ParseComponents(b []byte) ([]Component, error) {
	items, err := berItems(b)
	if err != nil && len(items) == 0 {
		return nil, err
	}
	var out []Component
	for _, it := range items {
		c := Component{Type: it.tag, OpCode: -1, InvokeID: -1}
		inner, err := berItems(it.val)
		if err != nil {
			return out, err
		}
		switch it.tag {
		case CompInvoke:
			ints := 0
			for _, e := range inner {
				switch e.tag {
				case 0x02:
					if ints == 0 {
						c.InvokeID = berInt(e.val)
					} else if ints == 1 {
						c.OpCode = berInt(e.val)
					}
					ints++
				case 0x30:
					parseUSSDArg(&c, e.val)
				}
			}
		case CompReturnResult:
			for _, e := range inner {
				switch e.tag {
				case 0x02:
					c.InvokeID = berInt(e.val)
				case 0x30:
					res, _ := berItems(e.val)
					for _, r := range res {
						switch r.tag {
						case 0x02:
							c.OpCode = berInt(r.val)
						case 0x30:
							parseUSSDArg(&c, r.val)
						}
					}
				}
			}
		case CompReturnError:
			ints := 0
			for _, e := range inner {
				if e.tag == 0x02 {
					if ints == 0 {
						c.InvokeID = berInt(e.val)
					} else {
						c.ErrorCode = berInt(e.val)
					}
					ints++
				}
			}
		case CompReject:
			for _, e := range inner {
				if e.tag == 0x02 {
					c.InvokeID = berInt(e.val)
				}
			}
		default:
			continue
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, errors.New("gsm0480: no components")
	}
	return out, nil
}

func ussdArg(text string) []byte {
	dcs, s := EncodeUSSD(text)
	return berTLV(0x30, append(berTLV(0x04, []byte{dcs}), berTLV(0x04, s)...))
}

// USSDInvoke builds an Invoke component carrying text, e.g. a network
// initiated unstructuredSS-Request that shows a menu and waits for input.
func USSDInvoke(invokeID, opCode int, text string) []byte {
	v := append(berIntTLV(0x02, invokeID), berIntTLV(0x02, opCode)...)
	return berTLV(CompInvoke, append(v, ussdArg(text)...))
}

// USSDResult builds the ReturnResult answering an Invoke with text.
func USSDResult(invokeID, opCode int, text string) []byte {
	res := berTLV(0x30, append(berIntTLV(0x02, opCode), ussdArg(text)...))
	return berTLV(CompReturnResult, append(berIntTLV(0x02, invokeID), res...))
}

// ReturnError builds a ReturnError component with a MAP error code.
func ReturnError(invokeID, code int) []byte {
	return berTLV(CompReturnError, append(berIntTLV(0x02, invokeID), berIntTLV(0x02, code)...))
}

// gsm7 is the GSM 7-bit default alphabet (TS 23.038 §6.2.1).
var gsm7 = []rune("@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞ\x1bÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?" +
	"¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà")

// gsm7ext is the default extension table, reached through ESC (0x1b).
var gsm7ext = map[byte]rune{0x0a: '\f', 0x14: '^', 0x28: '{', 0x29: '}', 0x2f: '\\', 0x3c: '[', 0x3d: '~', 0x3e: ']', 0x40: '|', 0x65: '€'}

var gsm7Rev, gsm7ExtRev = func() (map[rune]byte, map[rune]byte) {
	a, b := map[rune]byte{}, map[rune]byte{}
	for i, r := range gsm7 {
		if r != 0x1b {
			a[r] = byte(i)
		}
	}
	for k, r := range gsm7ext {
		b[r] = k
	}
	return a, b
}()

// septets maps text to GSM 7-bit septets, or reports that it needs UCS2.
func septets(text string) ([]byte, bool) {
	var out []byte
	for _, r := range text {
		if v, ok := gsm7Rev[r]; ok {
			out = append(out, v)
		} else if v, ok := gsm7ExtRev[r]; ok {
			out = append(out, 0x1b, v)
		} else {
			return nil, false
		}
	}
	return out, true
}

// Pack7 packs septets into octets (TS 23.038 §6.1.2.1.1), padding with CR
// when seven spare bits would otherwise read as '@' (§6.1.2.3.1).
func Pack7(s []byte) []byte {
	if len(s)%8 == 7 || (len(s) > 0 && len(s)%8 == 0 && s[len(s)-1] == '\r') {
		s = append(append([]byte{}, s...), '\r')
	}
	out := make([]byte, 0, (len(s)*7+7)/8)
	var acc uint32
	bits := 0
	for _, c := range s {
		acc |= uint32(c&0x7f) << bits
		bits += 7
		for bits >= 8 {
			out = append(out, byte(acc))
			acc >>= 8
			bits -= 8
		}
	}
	if bits > 0 {
		out = append(out, byte(acc))
	}
	return out
}

// Unpack7 reverses Pack7, dropping CR padding.
func Unpack7(b []byte) []byte {
	n := len(b) * 8 / 7
	out := make([]byte, 0, n)
	var acc uint32
	bits := 0
	for _, x := range b {
		acc |= uint32(x) << bits
		bits += 8
		for bits >= 7 && len(out) < n {
			out = append(out, byte(acc&0x7f))
			acc >>= 7
			bits -= 7
		}
	}
	if len(b)*8%7 == 0 && len(out) > 0 && out[len(out)-1] == '\r' {
		out = out[:len(out)-1]
	}
	return out
}

// EncodeUSSD encodes text as GSM 7-bit (DCS 0x0f) when it can, otherwise as
// UCS2 (DCS 0x48). USSD strings are limited to 160 octets.
func EncodeUSSD(text string) (byte, []byte) {
	if s, ok := septets(text); ok {
		if len(s) > 182 {
			s = s[:182]
		}
		return 0x0f, Pack7(s)
	}
	u := utf16.Encode([]rune(text))
	if len(u) > 80 {
		u = u[:80]
	}
	b := make([]byte, 0, 2*len(u))
	for _, x := range u {
		b = append(b, byte(x>>8), byte(x))
	}
	return 0x48, b
}

// DecodeUSSD decodes a USSD string: GSM 7-bit or UCS2 by data coding scheme.
func DecodeUSSD(dcs byte, b []byte) string {
	if isUCS2(dcs) {
		u := make([]uint16, 0, len(b)/2)
		for i := 0; i+1 < len(b); i += 2 {
			u = append(u, uint16(b[i])<<8|uint16(b[i+1]))
		}
		return string(utf16.Decode(u))
	}
	if is8bit(dcs) {
		return string(b)
	}
	var sb strings.Builder
	s := Unpack7(b)
	for i := 0; i < len(s); i++ {
		if s[i] == 0x1b && i+1 < len(s) {
			if r, ok := gsm7ext[s[i+1]]; ok {
				sb.WriteRune(r)
				i++
				continue
			}
		}
		sb.WriteRune(gsm7[s[i]&0x7f])
	}
	return sb.String()
}

// isUCS2 follows TS 23.038 §5 for the coding groups USSD uses.
func isUCS2(dcs byte) bool {
	switch dcs >> 4 {
	case 0x01:
		return dcs&0x0f == 0x01
	case 0x04, 0x05, 0x06, 0x07, 0x09:
		return dcs&0x0c == 0x08
	}
	return false
}

func is8bit(dcs byte) bool {
	switch dcs >> 4 {
	case 0x04, 0x05, 0x06, 0x07, 0x09:
		return dcs&0x0c == 0x04
	case 0x0f:
		return dcs&0x04 != 0
	}
	return false
}
