// Package diameter implements the Diameter base protocol (RFC 6733): message
// and AVP codec, a typed dictionary, peer state machines with RFC 3539
// watchdogs, and TCP, SCTP and TLS transports.
package diameter

import (
	"encoding/binary"
	"fmt"
	"math"
	"net"
	"time"
)

// AVP header flags (RFC 6733 §4.1).
const (
	FlagVendor    uint8 = 0x80
	FlagMandatory uint8 = 0x40
	FlagProtected uint8 = 0x20
)

// Well-known vendor identifiers.
const (
	Vendor3GPP uint32 = 10415
	VendorETSI uint32 = 13019
)

// DataType is a Diameter basic or derived AVP data format.
type DataType uint8

const (
	OctetString DataType = iota
	Integer32
	Integer64
	Unsigned32
	Unsigned64
	Float32
	Float64
	Grouped
	Address
	Time
	UTF8String
	DiameterIdentity
	DiameterURI
	Enumerated
	IPFilterRule
)

func (t DataType) String() string {
	return [...]string{"OctetString", "Integer32", "Integer64", "Unsigned32", "Unsigned64",
		"Float32", "Float64", "Grouped", "Address", "Time", "UTF8String", "DiameterIdentity",
		"DiameterURI", "Enumerated", "IPFilterRule"}[t]
}

// ntpEpochOffset is the number of seconds between 1900-01-01 and 1970-01-01.
const ntpEpochOffset = 2208988800

// AVP is a single attribute-value pair. Data always holds the encoded payload
// (without padding); for grouped AVPs the children are parsed on demand.
type AVP struct {
	Code   uint32
	Flags  uint8
	Vendor uint32
	Data   []byte

	children []*AVP
	parsed   bool
}

func (a *AVP) headerLen() int {
	if a.Flags&FlagVendor != 0 {
		return 12
	}
	return 8
}

// Len is the AVP length as carried in the header (header + data, no padding).
func (a *AVP) Len() int { return a.headerLen() + len(a.Data) }

func (a *AVP) paddedLen() int { return (a.Len() + 3) &^ 3 }

// Is reports whether the AVP matches the dictionary definition d.
func (a *AVP) Is(d *Def) bool { return a != nil && a.Code == d.Code && a.Vendor == d.Vendor }

func (a *AVP) appendTo(b []byte) []byte {
	l := a.Len()
	b = binary.BigEndian.AppendUint32(b, a.Code)
	b = append(b, a.Flags, byte(l>>16), byte(l>>8), byte(l))
	if a.Flags&FlagVendor != 0 {
		b = binary.BigEndian.AppendUint32(b, a.Vendor)
	}
	b = append(b, a.Data...)
	for i := l; i%4 != 0; i++ {
		b = append(b, 0)
	}
	return b
}

// Encode returns the padded wire encoding of the AVP.
func (a *AVP) Encode() []byte { return a.appendTo(make([]byte, 0, a.paddedLen())) }

// AVPError describes a malformed AVP; Code is the Diameter result code that
// should be returned to the sender.
type AVPError struct {
	Code   uint32
	Offset int
	Msg    string
}

func (e *AVPError) Error() string { return fmt.Sprintf("diameter: %s at offset %d", e.Msg, e.Offset) }

// DecodeAVPs parses a sequence of AVPs. Trailing padding of the final AVP may
// be absent, which some implementations do inside grouped AVPs.
func DecodeAVPs(b []byte) ([]*AVP, error) {
	var out []*AVP
	off := 0
	for len(b) > 0 {
		if len(b) < 8 {
			return out, &AVPError{Code: ResultInvalidAVPLength, Offset: off, Msg: "truncated AVP header"}
		}
		a := &AVP{Code: binary.BigEndian.Uint32(b[0:4]), Flags: b[4]}
		l := int(b[5])<<16 | int(b[6])<<8 | int(b[7])
		hl := 8
		if a.Flags&FlagVendor != 0 {
			hl = 12
			if len(b) < 12 {
				return out, &AVPError{Code: ResultInvalidAVPLength, Offset: off, Msg: "truncated vendor AVP header"}
			}
			a.Vendor = binary.BigEndian.Uint32(b[8:12])
		}
		if l < hl || l > len(b) {
			return out, &AVPError{Code: ResultInvalidAVPLength, Offset: off, Msg: fmt.Sprintf("invalid length %d for AVP %d", l, a.Code)}
		}
		a.Data = b[hl:l:l]
		pl := (l + 3) &^ 3
		if pl > len(b) {
			pl = len(b)
		}
		b = b[pl:]
		off += pl
		out = append(out, a)
	}
	return out, nil
}

// Children parses (once) and returns the members of a grouped AVP.
func (a *AVP) Children() []*AVP {
	if a == nil {
		return nil
	}
	if !a.parsed {
		a.children, _ = DecodeAVPs(a.Data)
		a.parsed = true
	}
	return a.children
}

// Child returns the first member of a grouped AVP matching d.
func (a *AVP) Child(d *Def) *AVP {
	for _, c := range a.Children() {
		if c.Is(d) {
			return c
		}
	}
	return nil
}

// ChildrenOf returns all members of a grouped AVP matching d.
func (a *AVP) ChildrenOf(d *Def) []*AVP {
	var out []*AVP
	for _, c := range a.Children() {
		if c.Is(d) {
			out = append(out, c)
		}
	}
	return out
}

// Path walks nested grouped AVPs and returns the first match of the last def.
func (a *AVP) Path(defs ...*Def) *AVP {
	cur := a
	for _, d := range defs {
		if cur == nil {
			return nil
		}
		cur = cur.Child(d)
	}
	return cur
}

// Uint32 decodes Unsigned32/Enumerated/Integer32 data. Nil-safe.
func (a *AVP) Uint32() uint32 {
	if a == nil || len(a.Data) != 4 {
		return 0
	}
	return binary.BigEndian.Uint32(a.Data)
}

// Int32 decodes Integer32/Enumerated data.
func (a *AVP) Int32() int32 { return int32(a.Uint32()) }

// Uint64 decodes Unsigned64/Integer64 data.
func (a *AVP) Uint64() uint64 {
	if a == nil || len(a.Data) != 8 {
		return 0
	}
	return binary.BigEndian.Uint64(a.Data)
}

// Float64 decodes Float64 data.
func (a *AVP) Float64() float64 { return math.Float64frombits(a.Uint64()) }

// String returns the payload as a string (UTF8String, DiameterIdentity, URI).
func (a *AVP) String() string {
	if a == nil {
		return ""
	}
	return string(a.Data)
}

// Bytes returns the raw payload.
func (a *AVP) Bytes() []byte {
	if a == nil {
		return nil
	}
	return a.Data
}

// Time decodes an NTP-format Time AVP.
func (a *AVP) Time() time.Time {
	if a == nil || len(a.Data) != 4 {
		return time.Time{}
	}
	s := int64(binary.BigEndian.Uint32(a.Data))
	// RFC 6733 §4.3.1: values with the MSB clear wrap after 2036.
	if s < 1<<31 {
		s += 1 << 32
	}
	return time.Unix(s-ntpEpochOffset, 0).UTC()
}

// Address decodes an Address AVP (IPv4 family 1 or IPv6 family 2).
func (a *AVP) Address() net.IP {
	if a == nil || len(a.Data) < 2 {
		return nil
	}
	fam := binary.BigEndian.Uint16(a.Data)
	switch {
	case fam == 1 && len(a.Data) == 6:
		return net.IP(append([]byte(nil), a.Data[2:]...)).To4()
	case fam == 2 && len(a.Data) == 18:
		return net.IP(append([]byte(nil), a.Data[2:]...))
	}
	return nil
}

// Def is a dictionary entry describing how an AVP is encoded.
type Def struct {
	Code   uint32
	Vendor uint32
	Name   string
	Type   DataType
	Flags  uint8
	Enum   map[uint32]string
}

func (d *Def) avp(data []byte) *AVP {
	return &AVP{Code: d.Code, Flags: d.Flags, Vendor: d.Vendor, Data: data}
}

// Raw builds an AVP from an already-encoded payload.
func (d *Def) Raw(b []byte) *AVP { return d.avp(append([]byte(nil), b...)) }

// Str builds an AVP from a string payload.
func (d *Def) Str(s string) *AVP { return d.avp([]byte(s)) }

// U32 builds an Unsigned32/Enumerated AVP.
func (d *Def) U32(v uint32) *AVP { return d.avp(binary.BigEndian.AppendUint32(nil, v)) }

// I32 builds an Integer32/Enumerated AVP.
func (d *Def) I32(v int32) *AVP { return d.U32(uint32(v)) }

// U64 builds an Unsigned64/Integer64 AVP.
func (d *Def) U64(v uint64) *AVP { return d.avp(binary.BigEndian.AppendUint64(nil, v)) }

// Time builds an NTP-format Time AVP.
func (d *Def) Time(t time.Time) *AVP {
	return d.U32(uint32(t.Unix() + ntpEpochOffset))
}

// Addr builds an Address AVP.
func (d *Def) Addr(ip net.IP) *AVP {
	if v4 := ip.To4(); v4 != nil {
		return d.avp(append([]byte{0, 1}, v4...))
	}
	return d.avp(append([]byte{0, 2}, ip.To16()...))
}

// Group builds a grouped AVP; nil children are skipped so optional members can
// be passed inline.
func (d *Def) Group(children ...*AVP) *AVP {
	var b []byte
	kept := children[:0:0]
	for _, c := range children {
		if c == nil {
			continue
		}
		b = c.appendTo(b)
		kept = append(kept, c)
	}
	a := d.avp(b)
	a.children, a.parsed = kept, true
	return a
}

// U32If returns the AVP only when ok is true (helper for optional AVPs).
func (d *Def) U32If(ok bool, v uint32) *AVP {
	if !ok {
		return nil
	}
	return d.U32(v)
}

// StrIf returns a string AVP only when s is non-empty.
func (d *Def) StrIf(s string) *AVP {
	if s == "" {
		return nil
	}
	return d.Str(s)
}

// RawIf returns an octet-string AVP only when b is non-empty.
func (d *Def) RawIf(b []byte) *AVP {
	if len(b) == 0 {
		return nil
	}
	return d.Raw(b)
}
