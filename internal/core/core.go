// Package core holds the services shared by every Diameter application:
// subscriber resolution with member separation, authentication vector
// generation with site-aware SQN management, and helpers for HSS-initiated
// procedures.
package core

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/auth"
	"lodestarnetworks.co.uk/hyperion/internal/config"
	"lodestarnetworks.co.uk/hyperion/internal/diameter"
	"lodestarnetworks.co.uk/hyperion/internal/federation"
	"lodestarnetworks.co.uk/hyperion/internal/metrics"
	"lodestarnetworks.co.uk/hyperion/internal/model"
	"lodestarnetworks.co.uk/hyperion/internal/store"
	"lodestarnetworks.co.uk/hyperion/internal/trace"
)

// S6aProcedures are HSS-initiated S6a/S6d procedures.
type S6aProcedures interface {
	CancelLocation(ctx context.Context, imsi string, cancellationType uint32, reattach bool) error
	PushSubscription(ctx context.Context, imsi string) error
	DeleteSubscriberData(ctx context.Context, imsi string, flags uint32, contextIDs []uint32) error
	Reset(ctx context.Context, memberID string) (int, error)
	// RestorePCSCF asks the serving MME/SGSN to re-establish the IMS PDN
	// connection with a working P-CSCF (TS 23.380 §5.4).
	RestorePCSCF(ctx context.Context, imsi string) (int, error)
}

// SWxProcedures are HSS-initiated SWx procedures towards the 3GPP AAA server.
type SWxProcedures interface {
	RestorePCSCF(ctx context.Context, imsi string) error
}

// CxProcedures are HSS-initiated Cx procedures.
type CxProcedures interface {
	Deregister(ctx context.Context, imsi string, reasonCode uint32, info string) error
	PushProfile(ctx context.Context, imsi string) error
}

// ShProcedures are HSS-initiated Sh procedures.
type ShProcedures interface {
	NotifyChange(ctx context.Context, sub *model.Subscriber, dataRef int, serviceIndication string)
}

// S6cProcedures are HSS-initiated S6c procedures.
type S6cProcedures interface {
	AlertServiceCentres(ctx context.Context, imsi string) int
}

// GSUPProcedures are HLR-initiated GSUP procedures towards OsmoMSC/VLRs and
// OsmoSGSNs.
type GSUPProcedures interface {
	PushSubscriberData(ctx context.Context, imsi string) error
	Withdraw(ctx context.Context, imsi string) error
	// AlertServiceCentre sends READY-FOR-SM to an SMSC connected over GSUP.
	AlertServiceCentre(ctx context.Context, imsi, unit string) error
}

// EventSink receives subscriber events for the activity log, webhooks and
// the live stream. Publish must not block.
type EventSink interface {
	Publish(e model.Event)
}

// UDMProcedures are UDM-initiated 5G procedures towards AMFs.
type UDMProcedures interface {
	NotifyDataChange(ctx context.Context, imsi string)
	Deregister(ctx context.Context, imsi, reason string) error
}

// Core is the shared HSS context.
type Core struct {
	Cfg     *config.Config
	Store   *store.Store
	Policy  *federation.Policy
	Node    *diameter.Node
	Metrics *metrics.Metrics
	Trace   *trace.Buffer
	Log     *slog.Logger
	Version string
	Started time.Time

	S6a  S6aProcedures
	Cx   CxProcedures
	Sh   ShProcedures
	S6c  S6cProcedures
	GSUP GSUPProcedures
	UDM  UDMProcedures
	SWx  SWxProcedures

	Events EventSink

	eir eirCache
}

// Errors returned by subscriber resolution.
var (
	ErrUnknownUser     = errors.New("unknown subscriber")
	ErrMemberSuspended = errors.New("member suspended")
	ErrNoKeys          = errors.New("subscriber has no authentication keys")
)

// Load resolves a subscriber and its member, enforcing member separation:
// the IMSI must still be owned by the member that provisioned it.
func (c *Core) Load(ctx context.Context, imsi string) (*model.Subscriber, *model.Member, error) {
	sub, err := c.Store.Subscriber(ctx, imsi)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil, ErrUnknownUser
	}
	if err != nil {
		return nil, nil, err
	}
	mem, err := c.Policy.Member(ctx, sub.MemberID)
	if err != nil {
		return nil, nil, fmt.Errorf("member %s for %s: %w", sub.MemberID, imsi, ErrUnknownUser)
	}
	if mem.Status == "suspended" {
		return sub, mem, ErrMemberSuspended
	}
	if sub.Status == "suspended" {
		return sub, mem, ErrUnknownUser
	}
	return sub, mem, nil
}

// Emit publishes a subscriber event; it never blocks the signalling path.
func (c *Core) Emit(ctx context.Context, e model.Event) {
	if c.Events == nil {
		return
	}
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	if e.Site == "" && c.Store != nil {
		e.Site = c.Store.Site()
	}
	if e.MemberID == "" && e.IMSI != "" && c.Policy != nil {
		if m := c.Policy.MemberForIMSI(ctx, e.IMSI); m != nil {
			e.MemberID = m.ID
		}
	}
	c.Events.Publish(e)
}

// IMSIFromNAI extracts the IMSI from "imsi@realm", "0<imsi>@nai..." (EAP
// identities) or a bare IMSI.
func IMSIFromNAI(s string) string {
	s, _, _ = strings.Cut(s, "@")
	if len(s) == 16 && (s[0] == '0' || s[0] == '6') {
		s = s[1:]
	}
	return s
}

// VectorType selects the authentication vector flavour.
type VectorType int

const (
	VecEUTRAN VectorType = iota
	VecUTRAN
	VecGERAN
	VecIMS
	VecEAPAKA
	VecEAPAKAPrime
	Vec5G
)

var vectorNames = [...]string{"eutran", "utran", "geran", "ims", "eap-aka", "eap-aka-prime", "5g"}

func (v VectorType) String() string { return vectorNames[v] }

// VectorOpts carries per-request derivation inputs.
type VectorOpts struct {
	PLMN        []byte // serving PLMN (TBCD) for KASME
	NetworkName string // access network identity for CK'/IK' or 5G serving network name
	OriginHost  string // requesting node, used to select the SQN array index
}

// AV is a generated authentication vector.
type AV struct {
	RAND, XRES, AUTN, CK, IK []byte
	KASME                    []byte
	SRES, Kc                 []byte
	CKPrime, IKPrime         []byte
	XRESStar, KAUSF          []byte
	SQN                      uint64
}

// IND returns the SQN array index for a serving node: a site-specific slot
// range keeps sites conflict-free, and hashing the node keeps vectors fetched
// by different MMEs from invalidating one another (TS 33.102 Annex C.3.4).
func (c *Core) IND(originHost string) uint32 {
	h := fnv.New32a()
	h.Write([]byte(strings.ToLower(originHost)))
	return uint32(c.Cfg.Auth.IndBase) + h.Sum32()%uint32(c.Cfg.Auth.IndCount)
}

func (c *Core) algorithm(sub *model.Subscriber, sec *model.Secrets) (auth.Algorithm, error) {
	isC := sub.Auth.OPType != "op"
	switch sub.Auth.Algorithm {
	case "milenage", "":
		return auth.NewMilenageWithConstants(sec.K, sec.OP, isC, sub.Auth.Milenage)
	case "tuak":
		p := auth.DefaultTuakParams
		if sub.Auth.Tuak != nil {
			p = *sub.Auth.Tuak
		}
		return auth.NewTuak(sec.K, sec.OP, isC, p)
	case "xor":
		return auth.NewXOR(sec.K)
	}
	return nil, fmt.Errorf("unsupported algorithm %q", sub.Auth.Algorithm)
}

// Algorithm returns the subscriber's algorithm instance.
func (c *Core) Algorithm(ctx context.Context, sub *model.Subscriber) (auth.Algorithm, error) {
	sec, err := c.Store.GetSecrets(ctx, sub.IMSI)
	if errors.Is(err, store.ErrNotFound) {
		return nil, ErrNoKeys
	}
	if err != nil {
		return nil, err
	}
	return c.algorithm(sub, sec)
}

func parseAMF(s string) [2]byte {
	var a [2]byte
	b, err := hex.DecodeString(s)
	if err == nil && len(b) == 2 {
		copy(a[:], b)
	} else {
		a = [2]byte{0x80, 0x00}
	}
	return a
}

// GenerateVectors reserves n sequence numbers and builds n vectors.
func (c *Core) GenerateVectors(ctx context.Context, sub *model.Subscriber, n int, typ VectorType, o VectorOpts) ([]AV, error) {
	if n < 1 {
		n = 1
	}
	if n > c.Cfg.Auth.MaxVectors {
		n = c.Cfg.Auth.MaxVectors
	}
	alg, err := c.Algorithm(ctx, sub)
	if err != nil {
		return nil, err
	}
	// The AMF separation bit is 1 for E-UTRAN, EAP-AKA' and 5G vectors and 0
	// for UMTS/GSM/IMS vectors (TS 33.401 §6.1.1, TS 33.402 §6.2, TS 33.501).
	sep := typ == VecEUTRAN || typ == VecEAPAKAPrime || typ == Vec5G
	amf := auth.WithSeparationBit(parseAMF(sub.Auth.AMF), sep)
	ind := c.IND(o.OriginHost)
	bitsN := c.Cfg.Auth.IndBits
	last, err := c.Store.AdvanceSQN(ctx, sub.IMSI, n, ind, bitsN)
	if err != nil {
		return nil, err
	}
	seqLast := last >> bitsN
	out := make([]AV, 0, n)
	for i := 0; i < n; i++ {
		sqn := (seqLast-uint64(n-1-i))<<bitsN | uint64(ind)
		q := auth.Generate(alg, auth.NewRAND(), sqn, amf)
		av := AV{RAND: q.RAND, XRES: q.XRES, AUTN: q.AUTN, CK: q.CK, IK: q.IK, SQN: sqn}
		switch typ {
		case VecEUTRAN:
			av.KASME = auth.KASME(q.CK, q.IK, o.PLMN, q.SQNxorAK)
		case VecGERAN, VecUTRAN:
			av.SRES, av.Kc = auth.C2(q.XRES), auth.C3(q.CK, q.IK)
		case VecEAPAKAPrime:
			av.CKPrime, av.IKPrime = auth.CKIKPrime(q.CK, q.IK, o.NetworkName, q.SQNxorAK)
		case Vec5G:
			av.XRESStar = auth.XRESStar(q.CK, q.IK, o.NetworkName, q.RAND, q.XRES)
			av.KAUSF = auth.KAUSF(q.CK, q.IK, o.NetworkName, q.SQNxorAK)
		}
		out = append(out, av)
	}
	if c.Metrics != nil {
		c.Metrics.AuthVectors.WithLabelValues(typ.String(), sub.MemberID).Add(float64(n))
		c.Metrics.Series.Add("auth", int64(n))
	}
	c.Emit(ctx, model.Event{Type: "auth", IMSI: sub.IMSI, MemberID: sub.MemberID, Interface: vectorInterface(typ, o.OriginHost),
		Node: strings.TrimPrefix(o.OriginHost, "gsup:"), Data: map[string]any{"vectors": n, "kind": typ.String()}})
	return out, nil
}

// vectorInterface names the interface a vector type is requested on.
func vectorInterface(t VectorType, origin string) string {
	switch t {
	case VecEUTRAN:
		return "S6a"
	case VecUTRAN, VecGERAN:
		if strings.HasPrefix(origin, "gsup:") {
			return "GSUP"
		}
		return "S6d"
	case VecIMS:
		return "Cx"
	case VecEAPAKA, VecEAPAKAPrime:
		return "SWx"
	case Vec5G:
		return "Nudm"
	}
	return ""
}

// Resync verifies RAND||AUTS and sets SQN_HE to SQN_MS so the next vector
// is accepted by the USIM (TS 33.102 §6.3.5).
func (c *Core) Resync(ctx context.Context, sub *model.Subscriber, randV, auts []byte) error {
	alg, err := c.Algorithm(ctx, sub)
	if err != nil {
		return err
	}
	sqnMS, err := auth.Resync(alg, randV, auts)
	res := "ok"
	if err != nil {
		res = "mac_failure"
	}
	if c.Metrics != nil {
		c.Metrics.AuthResync.WithLabelValues(sub.MemberID, res).Inc()
	}
	if err != nil {
		c.Log.Warn("SQN re-synchronisation failed", "imsi", sub.IMSI, "err", err)
		return err
	}
	if err := c.Store.SetSQN(ctx, sub.IMSI, sqnMS); err != nil {
		return err
	}
	c.Log.Info("SQN re-synchronised", "imsi", sub.IMSI, "seq_ms", sqnMS>>c.Cfg.Auth.IndBits, "ind_ms", sqnMS&(1<<c.Cfg.Auth.IndBits-1))
	c.UpdateEPSState(ctx, sub, func(st *model.EPSState) { st.ResyncCount++ })
	return nil
}

// UpdateEPSState applies fn to the subscriber's EPS state and saves it.
func (c *Core) UpdateEPSState(ctx context.Context, sub *model.Subscriber, fn func(*model.EPSState)) *model.EPSState {
	st, err := c.Store.EPSState(ctx, sub.IMSI)
	if err != nil {
		c.Log.Warn("load EPS state", "imsi", sub.IMSI, "err", err)
		return nil
	}
	if st == nil {
		st = &model.EPSState{IMSI: sub.IMSI}
	}
	st.MemberID = sub.MemberID
	fn(st)
	if err := c.Store.Put(ctx, st); err != nil {
		c.Log.Warn("save EPS state", "imsi", sub.IMSI, "err", err)
	}
	return st
}

// UpdateIMSState applies fn to the subscriber's IMS state and saves it.
func (c *Core) UpdateIMSState(ctx context.Context, sub *model.Subscriber, fn func(*model.IMSState)) *model.IMSState {
	st, err := c.Store.IMSState(ctx, sub.IMSI)
	if err != nil {
		c.Log.Warn("load IMS state", "imsi", sub.IMSI, "err", err)
		return nil
	}
	if st == nil {
		st = &model.IMSState{IMSI: sub.IMSI, Registrations: map[string]string{}}
	}
	if st.Registrations == nil {
		st.Registrations = map[string]string{}
	}
	st.MemberID = sub.MemberID
	fn(st)
	if err := c.Store.Put(ctx, st); err != nil {
		c.Log.Warn("save IMS state", "imsi", sub.IMSI, "err", err)
	}
	return st
}

// NewRequest builds an HSS-initiated request header.
func (c *Core) NewRequest(app, cmd uint32, destHost, destRealm string) *diameter.Message {
	m := diameter.NewRequest(cmd, app)
	host, realm := c.Node.Identity()
	m.Add(diameter.SessionID.Str(c.Node.NewSessionID()))
	m.Add(diameter.VendorSpecificApplicationID.Group(diameter.VendorID.U32(diameter.Vendor3GPP), diameter.AuthApplicationID.U32(app)))
	m.Add(diameter.AuthSessionState.U32(1))
	m.Add(diameter.OriginHost.Str(host), diameter.OriginRealm.Str(realm))
	m.Add(diameter.DestinationHost.StrIf(destHost), diameter.DestinationRealm.Str(destRealm))
	return m
}

// Send dispatches an HSS-initiated request and records the outcome.
func (c *Core) Send(ctx context.Context, procedure string, m *diameter.Message) (*diameter.Message, error) {
	ans, err := c.Node.Send(ctx, m)
	result := "error"
	if err == nil {
		code, _, _ := ans.ResultCodes()
		result = fmt.Sprint(code)
	}
	if c.Metrics != nil {
		c.Metrics.HSSInitiated.WithLabelValues(procedure, result).Inc()
	}
	return ans, err
}

// Audit records an operational event.
func (c *Core) Audit(ctx context.Context, actor, member, action, entity, id, detail string) {
	c.Store.Audit(ctx, model.AuditEntry{Actor: actor, MemberID: member, Action: action, Entity: entity, EntityID: id, Detail: detail})
}

// EncodeTBCD encodes a digit string as TBCD (TS 29.002), padding with F.
func EncodeTBCD(digits string) []byte {
	digits = strings.TrimPrefix(digits, "+")
	out := make([]byte, (len(digits)+1)/2)
	for i := range out {
		lo := tbcdNibble(digits[2*i])
		hi := byte(0xf)
		if 2*i+1 < len(digits) {
			hi = tbcdNibble(digits[2*i+1])
		}
		out[i] = hi<<4 | lo
	}
	return out
}

func tbcdNibble(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c == '*':
		return 0xa
	case c == '#':
		return 0xb
	}
	return 0xf
}

// DecodeTBCD decodes TBCD digits, stopping at the F filler.
func DecodeTBCD(b []byte) string {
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

// PLMNString decodes a TBCD PLMN to MCC+MNC digits ("" on error).
func PLMNString(b []byte) string {
	mcc, mnc, err := auth.DecodePLMN(b)
	if err != nil {
		return ""
	}
	return mcc + mnc
}

// PeerScope returns the members a Diameter peer may act for; nil means
// unrestricted (shared federation node or unscoped peer).
func PeerScope(p *diameter.Peer) []string {
	if p == nil || p.Config == nil || len(p.Config.Members) == 0 {
		return nil
	}
	for _, m := range p.Config.Members {
		if m == "*" {
			return nil
		}
	}
	return p.Config.Members
}

// PeerAllowsMember enforces member separation for member-scoped peers.
func PeerAllowsMember(p *diameter.Peer, memberID string) bool {
	scope := PeerScope(p)
	if scope == nil {
		return true
	}
	for _, m := range scope {
		if m == memberID {
			return true
		}
	}
	return false
}

// PeerAllowsServingPLMN reports whether a member-scoped peer may claim to
// serve the given PLMN (it must belong to one of the peer's members).
func (c *Core) PeerAllowsServingPLMN(ctx context.Context, p *diameter.Peer, plmn string) bool {
	if PeerScope(p) == nil {
		return true
	}
	m := c.Policy.MemberByPLMN(ctx, plmn)
	return m != nil && PeerAllowsMember(p, m.ID)
}

// RestorePCSCF runs HSS-based P-CSCF restoration (TS 23.380 §5.4) for a
// subscriber whose P-CSCF failed: the MME/SGSN (IDR with the P-CSCF
// Restoration Request flag) and the 3GPP AAA server (PPR) make the UE
// re-establish its IMS PDN connection and pick another P-CSCF.
func (c *Core) RestorePCSCF(ctx context.Context, imsi, trigger string) (int, error) {
	n := 0
	var firstErr error
	if c.S6a != nil {
		k, err := c.S6a.RestorePCSCF(ctx, imsi)
		n += k
		firstErr = err
	}
	if c.SWx != nil {
		if err := c.SWx.RestorePCSCF(ctx, imsi); err == nil {
			n++
		} else if firstErr == nil {
			firstErr = err
		}
	}
	res := "ok"
	if n == 0 && firstErr != nil {
		res = firstErr.Error()
	}
	c.Emit(ctx, model.Event{Type: "pcscf.restoration", IMSI: imsi, Interface: "Cx", Result: res,
		Data: map[string]any{"trigger": trigger, "nodes": n}})
	if n > 0 {
		return n, nil
	}
	return 0, firstErr
}
