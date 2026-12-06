// Package trace keeps a bounded ring of decoded Diameter messages for the
// operator console, with authentication key material redacted.
package trace

import (
	"encoding/hex"
	"strings"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/auth"
	"lodestarnetworks.co.uk/hyperion/internal/diameter"
)

// Node is a decoded AVP.
type Node struct {
	Name     string  `json:"name"`
	Code     uint32  `json:"code"`
	Vendor   uint32  `json:"vendor,omitempty"`
	Value    string  `json:"value,omitempty"`
	Children []*Node `json:"children,omitempty"`
}

// Entry is one traced message.
type Entry struct {
	Seq       uint64    `json:"seq"`
	Time      time.Time `json:"time"`
	Direction string    `json:"direction"` // in | out
	Peer      string    `json:"peer"`
	App       string    `json:"app"`
	Command   string    `json:"command"`
	Request   bool      `json:"request"`
	HopByHop  uint32    `json:"hop_by_hop"`
	EndToEnd  uint32    `json:"end_to_end"`
	SessionID string    `json:"session_id,omitempty"`
	User      string    `json:"user,omitempty"`
	Result    uint32    `json:"result,omitempty"`
	AVPs      []*Node   `json:"avps"`
}

// Buffer is a fixed-size ring of entries.
type Buffer struct {
	mu      sync.Mutex
	ring    []*Entry
	pos     int
	seq     uint64
	enabled bool
}

// New creates a buffer holding n entries.
func New(n int) *Buffer { return &Buffer{ring: make([]*Entry, n), enabled: true} }

// SetEnabled toggles capture.
func (b *Buffer) SetEnabled(v bool) { b.mu.Lock(); b.enabled = v; b.mu.Unlock() }

// Enabled reports whether capture is active.
func (b *Buffer) Enabled() bool { b.mu.Lock(); defer b.mu.Unlock(); return b.enabled }

var redacted = map[*diameter.Def]bool{
	diameter.XRES: true, diameter.KASME: true, diameter.Kc: true, diameter.SRES: true,
	diameter.ConfidentialityKey: true, diameter.IntegrityKey: true, diameter.SIPAuthorization: true,
	diameter.DigestHA1: true,
}

var tbcdDefs = map[*diameter.Def]bool{
	diameter.MSISDN: true, diameter.AMSISDN: true, diameter.STNSR: true, diameter.MMENumberForMTSMS: true,
	diameter.SGSNNumber: true, diameter.SCAddress: true, diameter.MSCNumber: true, diameter.GMLCNumber: true,
}

func tbcd(b []byte) string {
	const digits = "0123456789*#abc"
	var sb strings.Builder
	for _, c := range b {
		for _, n := range []byte{c & 0xf, c >> 4} {
			if n == 0xf {
				return sb.String()
			}
			sb.WriteByte(digits[n])
		}
	}
	return sb.String()
}

func decode(avps []*diameter.AVP, depth int) []*Node {
	out := make([]*Node, 0, len(avps))
	for _, a := range avps {
		d := diameter.Lookup(a.Code, a.Vendor)
		n := &Node{Code: a.Code, Vendor: a.Vendor, Name: "AVP-" + itoa(a.Code)}
		if d == nil {
			n.Value = hex.EncodeToString(a.Data)
			out = append(out, n)
			continue
		}
		n.Name = d.Name
		switch {
		case redacted[d]:
			n.Value = "«redacted»"
		case tbcdDefs[d]:
			n.Value = tbcd(a.Data) + " (TBCD)"
		case d == diameter.VisitedPLMNID:
			if mcc, mnc, err := auth.DecodePLMN(a.Data); err == nil {
				n.Value = mcc + "-" + mnc
			} else {
				n.Value = hex.EncodeToString(a.Data)
			}
		case d.Type == diameter.Grouped && depth < 8:
			n.Children = decode(a.Children(), depth+1)
		case d.Type == diameter.Unsigned32 || d.Type == diameter.Enumerated || d.Type == diameter.Integer32:
			n.Value = itoa(a.Uint32())
		case d.Type == diameter.Unsigned64:
			n.Value = utoa(a.Uint64())
		case d.Type == diameter.Address:
			if ip := a.Address(); ip != nil {
				n.Value = ip.String()
			}
		case d.Type == diameter.Time:
			n.Value = a.Time().Format(time.RFC3339)
		case d.Type == diameter.UTF8String || d.Type == diameter.DiameterIdentity || d.Type == diameter.DiameterURI:
			n.Value = a.String()
		default:
			if d == diameter.CxUserData || d == diameter.ShUserData || d == diameter.GBAUserSecSettings {
				n.Value = string(a.Data)
			} else {
				n.Value = hex.EncodeToString(a.Data)
			}
		}
		out = append(out, n)
	}
	return out
}

// Record captures a message.
func (b *Buffer) Record(inbound bool, peer string, m *diameter.Message) {
	b.mu.Lock()
	if !b.enabled {
		b.mu.Unlock()
		return
	}
	b.seq++
	seq := b.seq
	b.mu.Unlock()
	dir := "out"
	if inbound {
		dir = "in"
	}
	e := &Entry{
		Seq: seq, Time: time.Now().UTC(), Direction: dir, Peer: peer,
		App: diameter.AppName(m.AppID), Command: diameter.CommandAbbrev(m.AppID, m.Code, m.IsRequest()),
		Request: m.IsRequest(), HopByHop: m.HopByHop, EndToEnd: m.EndToEnd,
		SessionID: m.SessionIDValue(), User: userOf(m), AVPs: decode(m.AVPs, 0),
	}
	if !m.IsRequest() {
		e.Result, _, _ = m.ResultCodes()
	}
	b.mu.Lock()
	b.ring[b.pos] = e
	b.pos = (b.pos + 1) % len(b.ring)
	b.mu.Unlock()
}

// RecordEntry captures a message of another protocol (GSUP, 5G SBI) that
// its handler has already decoded and redacted.
func (b *Buffer) RecordEntry(inbound bool, e *Entry) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.enabled {
		return
	}
	b.seq++
	e.Seq, e.Time, e.Direction = b.seq, time.Now().UTC(), "out"
	if inbound {
		e.Direction = "in"
	}
	if e.AVPs == nil {
		e.AVPs = []*Node{}
	}
	b.ring[b.pos] = e
	b.pos = (b.pos + 1) % len(b.ring)
}

func userOf(m *diameter.Message) string {
	if u := m.UserNameValue(); u != "" {
		return u
	}
	if p := m.Str(diameter.PublicIdentity); p != "" {
		return p
	}
	if ui := m.Find(diameter.UserIdentity); ui != nil {
		return ui.Child(diameter.PublicIdentity).String()
	}
	return ""
}

// Query returns newest-first entries matching the filter.
func (b *Buffer) Query(user, peer, command string, limit int) []*Entry {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []*Entry
	n := len(b.ring)
	for i := 0; i < n && len(out) < limit; i++ {
		e := b.ring[(b.pos-1-i+n)%n]
		if e == nil {
			break
		}
		if user != "" && !strings.Contains(strings.ToLower(e.User), strings.ToLower(user)) {
			continue
		}
		if peer != "" && !strings.Contains(strings.ToLower(e.Peer), strings.ToLower(peer)) {
			continue
		}
		if command != "" && !strings.EqualFold(e.Command, command) {
			continue
		}
		out = append(out, e)
	}
	return out
}

func itoa(v uint32) string { return utoa(uint64(v)) }

func utoa(v uint64) string {
	if v == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}
