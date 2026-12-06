package diameter

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Command flags (RFC 6733 §3).
const (
	FlagRequest       uint8 = 0x80
	FlagProxiable     uint8 = 0x40
	FlagError         uint8 = 0x20
	FlagRetransmitted uint8 = 0x10
)

const (
	headerLen = 20
	// MaxMessageSize bounds memory used by a single inbound message.
	MaxMessageSize = 1 << 20
)

// Message is a Diameter request or answer.
type Message struct {
	Flags    uint8
	Code     uint32
	AppID    uint32
	HopByHop uint32
	EndToEnd uint32
	AVPs     []*AVP
}

// NewRequest creates a proxiable request for the given command and application.
func NewRequest(code, app uint32) *Message {
	return &Message{Flags: FlagRequest | FlagProxiable, Code: code, AppID: app}
}

// IsRequest reports whether the R bit is set.
func (m *Message) IsRequest() bool { return m.Flags&FlagRequest != 0 }

// IsError reports whether the E bit is set.
func (m *Message) IsError() bool { return m.Flags&FlagError != 0 }

// Add appends AVPs, skipping nil values.
func (m *Message) Add(avps ...*AVP) *Message {
	for _, a := range avps {
		if a != nil {
			m.AVPs = append(m.AVPs, a)
		}
	}
	return m
}

// Find returns the first top-level AVP matching d.
func (m *Message) Find(d *Def) *AVP {
	for _, a := range m.AVPs {
		if a.Is(d) {
			return a
		}
	}
	return nil
}

// FindAll returns every top-level AVP matching d.
func (m *Message) FindAll(d *Def) []*AVP {
	var out []*AVP
	for _, a := range m.AVPs {
		if a.Is(d) {
			out = append(out, a)
		}
	}
	return out
}

// Path finds a top-level AVP and walks into grouped children.
func (m *Message) Path(defs ...*Def) *AVP {
	if len(defs) == 0 {
		return nil
	}
	a := m.Find(defs[0])
	if len(defs) == 1 {
		return a
	}
	return a.Path(defs[1:]...)
}

// Remove deletes all top-level AVPs matching d.
func (m *Message) Remove(d *Def) {
	out := m.AVPs[:0]
	for _, a := range m.AVPs {
		if !a.Is(d) {
			out = append(out, a)
		}
	}
	m.AVPs = out
}

// Len is the encoded message length.
func (m *Message) Len() int {
	n := headerLen
	for _, a := range m.AVPs {
		n += a.paddedLen()
	}
	return n
}

// Encode serialises the message.
func (m *Message) Encode() []byte {
	l := m.Len()
	b := make([]byte, headerLen, l)
	b[0] = 1
	b[1], b[2], b[3] = byte(l>>16), byte(l>>8), byte(l)
	b[4] = m.Flags
	b[5], b[6], b[7] = byte(m.Code>>16), byte(m.Code>>8), byte(m.Code)
	binary.BigEndian.PutUint32(b[8:], m.AppID)
	binary.BigEndian.PutUint32(b[12:], m.HopByHop)
	binary.BigEndian.PutUint32(b[16:], m.EndToEnd)
	for _, a := range m.AVPs {
		b = a.appendTo(b)
	}
	return b
}

// ErrUnsupportedVersion is returned for messages whose version is not 1.
var ErrUnsupportedVersion = errors.New("diameter: unsupported version")

// Decode parses a complete message. On AVP errors the header and the AVPs
// decoded so far are returned together with an *AVPError.
func Decode(b []byte) (*Message, error) {
	if len(b) < headerLen {
		return nil, fmt.Errorf("diameter: short message (%d bytes)", len(b))
	}
	if b[0] != 1 {
		return nil, ErrUnsupportedVersion
	}
	l := int(b[1])<<16 | int(b[2])<<8 | int(b[3])
	if l != len(b) || l%4 != 0 {
		return nil, fmt.Errorf("diameter: invalid message length %d (have %d)", l, len(b))
	}
	m := &Message{
		Flags:    b[4],
		Code:     uint32(b[5])<<16 | uint32(b[6])<<8 | uint32(b[7]),
		AppID:    binary.BigEndian.Uint32(b[8:]),
		HopByHop: binary.BigEndian.Uint32(b[12:]),
		EndToEnd: binary.BigEndian.Uint32(b[16:]),
	}
	avps, err := DecodeAVPs(b[headerLen:])
	m.AVPs = avps
	return m, err
}

// ReadMessage reads one length-delimited message from r.
func ReadMessage(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != 1 {
		return nil, ErrUnsupportedVersion
	}
	l := int(hdr[1])<<16 | int(hdr[2])<<8 | int(hdr[3])
	if l < headerLen || l > MaxMessageSize {
		return nil, fmt.Errorf("diameter: invalid message length %d", l)
	}
	buf := make([]byte, l)
	copy(buf, hdr[:])
	if _, err := io.ReadFull(r, buf[4:]); err != nil {
		return nil, err
	}
	return buf, nil
}

// Answer creates an answer skeleton for a request: same command, application
// and identifiers, P bit copied, Session-Id echoed as the first AVP.
func (m *Message) Answer() *Message {
	a := &Message{
		Flags:    m.Flags & FlagProxiable,
		Code:     m.Code,
		AppID:    m.AppID,
		HopByHop: m.HopByHop,
		EndToEnd: m.EndToEnd,
	}
	if sid := m.Find(SessionID); sid != nil {
		a.AVPs = append(a.AVPs, SessionID.Raw(sid.Data))
	}
	return a
}

// Result appends a Result-Code AVP.
func (m *Message) Result(code uint32) *Message { return m.Add(ResultCode.U32(code)) }

// Experimental appends an Experimental-Result grouped AVP.
func (m *Message) Experimental(vendor, code uint32) *Message {
	return m.Add(ExperimentalResult.Group(VendorID.U32(vendor), ExperimentalResultCode.U32(code)))
}

// ErrorAnswer builds an answer carrying a base protocol or application error.
// The E bit is set for protocol errors (3xxx). Offending AVPs are reported in
// Failed-AVP.
func (m *Message) ErrorAnswer(code uint32, msg string, failed ...*AVP) *Message {
	a := m.Answer()
	if code >= 3000 && code < 4000 {
		a.Flags |= FlagError
	}
	a.Result(code)
	if msg != "" {
		a.Add(ErrorMessage.Str(msg))
	}
	if len(failed) > 0 {
		a.Add(FailedAVP.Group(failed...))
	}
	return a
}

// ResultCodes returns the Result-Code, or the Experimental-Result code and
// vendor when present.
func (m *Message) ResultCodes() (code uint32, vendor uint32, experimental bool) {
	if rc := m.Find(ResultCode); rc != nil {
		return rc.Uint32(), 0, false
	}
	if er := m.Find(ExperimentalResult); er != nil {
		return er.Child(ExperimentalResultCode).Uint32(), er.Child(VendorID).Uint32(), true
	}
	return 0, 0, false
}

// Succeeded reports whether the answer carries a 2xxx result.
func (m *Message) Succeeded() bool {
	c, _, _ := m.ResultCodes()
	return c >= 2000 && c < 3000
}

// Str returns the string value of the first top-level AVP matching d.
func (m *Message) Str(d *Def) string { return m.Find(d).String() }

// U32 returns the Unsigned32 value of the first top-level AVP matching d.
func (m *Message) U32(d *Def) uint32 { return m.Find(d).Uint32() }

// Has reports whether an AVP matching d is present.
func (m *Message) Has(d *Def) bool { return m.Find(d) != nil }

// SessionIDValue returns the Session-Id.
func (m *Message) SessionIDValue() string { return m.Str(SessionID) }

// OriginHostValue returns the Origin-Host.
func (m *Message) OriginHostValue() string { return m.Str(OriginHost) }

// OriginRealmValue returns the Origin-Realm.
func (m *Message) OriginRealmValue() string { return m.Str(OriginRealm) }

// UserNameValue returns the User-Name.
func (m *Message) UserNameValue() string { return m.Str(UserName) }

// Clone returns a shallow copy with a copied AVP slice.
func (m *Message) Clone() *Message {
	c := *m
	c.AVPs = append([]*AVP(nil), m.AVPs...)
	return &c
}
