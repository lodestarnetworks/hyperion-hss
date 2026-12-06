// Package cx implements the HSS side of the IMS Cx/Dx interface (TS 29.228,
// TS 29.229): UAR, MAR, SAR, LIR and HSS-initiated RTR and PPR.
package cx

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/core"
	d "lodestarnetworks.co.uk/hyperion/internal/diameter"
	"lodestarnetworks.co.uk/hyperion/internal/federation"
	"lodestarnetworks.co.uk/hyperion/internal/ims"
	"lodestarnetworks.co.uk/hyperion/internal/model"
	"lodestarnetworks.co.uk/hyperion/internal/store"
)

// Server-Assignment-Type values (TS 29.229 §6.3.15).
const (
	satNoAssignment          = 0
	satRegistration          = 1
	satReRegistration        = 2
	satUnregisteredUser      = 3
	satTimeoutDeregistration = 4
	satUserDeregistration    = 5
	satTimeoutDeregStoreName = 6
	satUserDeregStoreName    = 7
	satAdministrativeDereg   = 8
	satAuthenticationFailure = 9
	satAuthenticationTimeout = 10
	satDeregistrationTooMuch = 11
)

// Authentication schemes (TS 29.229 §6.3.9).
const (
	SchemeAKAv1      = "Digest-AKAv1-MD5"
	SchemeAKAv2      = "Digest-AKAv2-SHA-256"
	SchemeSIPDigest  = "SIP Digest"
	SchemeDigestMD5  = "Digest-MD5"
	SchemeNASSBundle = "NASS-Bundled"
	SchemeEarlyIMS   = "Early-IMS-Security"
	SchemeUnknown    = "Unknown"
)

// Cx serves the IMS registration interface towards I-CSCF and S-CSCF.
type Cx struct{ c *core.Core }

// Register installs the handlers.
func Register(c *core.Core) *Cx {
	h := &Cx{c: c}
	app := d.AppSpec{ID: d.AppCx, Vendor: d.Vendor3GPP}
	c.Node.Handle(app, d.CmdUserAuthorization, h.uar)
	c.Node.Handle(app, d.CmdMultimediaAuth, h.mar)
	c.Node.Handle(app, d.CmdServerAssignment, h.sar)
	c.Node.Handle(app, d.CmdLocationInfo, h.lir)
	c.Cx = h
	return h
}

func (h *Cx) answer(req *d.Message) *d.Message {
	a := req.Answer()
	a.Add(d.VendorSpecificApplicationID.Group(d.VendorID.U32(d.Vendor3GPP), d.AuthApplicationID.U32(d.AppCx)))
	return a
}

func (h *Cx) ok(req *d.Message) *d.Message {
	return h.answer(req).Result(d.ResultSuccess).Add(d.AuthSessionState.U32(1))
}

func (h *Cx) exp(req *d.Message, code uint32) *d.Message {
	return h.answer(req).Experimental(d.Vendor3GPP, code).Add(d.AuthSessionState.U32(1))
}

func (h *Cx) result(req *d.Message, code uint32) *d.Message {
	return h.answer(req).Result(code).Add(d.AuthSessionState.U32(1))
}

func (h *Cx) loader(ctx context.Context) ims.ProfileLoader {
	cache := map[string]*model.IMSServiceProfile{}
	return func(id string) *model.IMSServiceProfile {
		if id == "" {
			return nil
		}
		if p, ok := cache[id]; ok {
			return p
		}
		p, err := store.Get[model.IMSServiceProfile](ctx, h.c.Store, id)
		if err != nil {
			p = nil
		}
		cache[id] = p
		return p
	}
}

// resolve finds the subscriber by IMPU and/or IMPI and checks they match.
func (h *Cx) resolve(ctx context.Context, p *d.Peer, impi, impu string) (*model.Subscriber, *model.Member, uint32) {
	var sub *model.Subscriber
	var err error
	switch {
	case impu != "":
		sub, err = h.c.Store.SubscriberByIMPU(ctx, impu)
	case impi != "":
		sub, err = h.c.Store.SubscriberByIMPI(ctx, impi)
	default:
		return nil, nil, d.ExpErrorUserUnknown
	}
	if err != nil {
		return nil, nil, d.ExpErrorUserUnknown
	}
	if impi != "" && !strings.EqualFold(sub.IMS.IMPI, impi) {
		return nil, nil, d.ExpErrorIdentitiesDontMatch
	}
	sub2, mem, lerr := h.c.Load(ctx, sub.IMSI)
	if lerr != nil || !sub.IMS.Enabled || !mem.Services.IMS || !core.PeerAllowsMember(p, mem.ID) {
		return nil, nil, d.ExpErrorUserUnknown
	}
	return sub2, mem, 0
}

func (h *Cx) serverCapabilities(sub *model.Subscriber, mem *model.Member) *d.AVP {
	var g []*d.AVP
	for _, c := range mem.IMS.MandatoryCapabilities {
		g = append(g, d.MandatoryCapability.U32(c))
	}
	for _, c := range mem.IMS.OptionalCapabilities {
		g = append(g, d.OptionalCapability.U32(c))
	}
	names := mem.IMS.SCSCFNames
	if sub.IMS.PreferredSCSCF != "" {
		names = append([]string{sub.IMS.PreferredSCSCF}, names...)
	}
	for _, n := range names {
		g = append(g, d.ServerName.Str(n))
	}
	return d.ServerCapabilities.Group(g...)
}

func chargingInformation(mem *model.Member) *d.AVP {
	i := mem.IMS
	if i.PrimaryCCF == "" && i.PrimaryECF == "" {
		return nil
	}
	return d.ChargingInformation.Group(d.PrimaryEventChargingFunctionName.StrIf(i.PrimaryECF),
		d.SecondaryEventChargingFunctionName.StrIf(i.SecondaryECF),
		d.PrimaryChargingCollectionFunctionName.StrIf(i.PrimaryCCF),
		d.SecondaryChargingCollectionFunctionName.StrIf(i.SecondaryCCF))
}

// imsRoaming checks the Visited-Network-Identifier against federation policy.
func (h *Cx) imsRoaming(ctx context.Context, sub *model.Subscriber, mem *model.Member, visitedNetwork string) federation.Decision {
	visited := ""
	if visitedNetwork != "" && !strings.EqualFold(visitedNetwork, mem.IMSDomain) && !strings.EqualFold(visitedNetwork, mem.Realm) {
		vm := h.c.Policy.MemberByRealm(ctx, visitedNetwork)
		if vm == nil {
			return federation.Decision{Home: mem.ID, Roaming: true, Reason: "visited network " + visitedNetwork + " is not a federation member"}
		}
		if vm.ID != mem.ID {
			visited = vm.HomePLMN().String()
		}
	}
	return h.c.Policy.CheckAccess(ctx, sub, mem, visited, federation.ServiceVoice)
}

func registered(st *model.IMSState, impu string) string {
	return st.Registration(impu)
}

// --- UAR/UAA (TS 29.228 §6.1.1) --------------------------------------------------

func (h *Cx) uar(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
	impi, impu := req.UserNameValue(), req.Str(d.PublicIdentity)
	sub, mem, code := h.resolve(ctx, p, impi, impu)
	if code != 0 {
		return h.exp(req, code)
	}
	emergency := req.U32(d.UARFlags)&1 != 0
	// A barred IMPU (such as the IMSI-derived temporary identity, TS 23.003
	// §13.4B) may register when its implicit set holds a non-barred identity.
	if u := ims.FindIMPU(sub, impu); u != nil && u.Barred && !emergency {
		usable := false
		for _, x := range ims.ImplicitSet(sub, impu) {
			usable = usable || !x.Barred
		}
		if !usable {
			return h.result(req, d.ResultAuthorizationRejected)
		}
	}
	if !emergency {
		if dec := h.imsRoaming(ctx, sub, mem, req.Str(d.VisitedNetworkIdentifier)); !dec.Allowed {
			h.c.Log.Info("IMS registration refused by federation policy", "impu", impu, "reason", dec.Reason)
			return h.exp(req, d.ExpErrorRoamingNotAllowed)
		}
	}
	st, _ := h.c.Store.IMSState(ctx, sub.IMSI)
	authType := req.U32(d.UserAuthorizationType)
	scscf := ""
	if st != nil {
		scscf = st.SCSCFName
	}
	switch authType {
	case 1: // DE_REGISTRATION
		if scscf == "" {
			return h.exp(req, d.ExpErrorIdentityNotRegistered)
		}
		return h.ok(req).Add(d.ServerName.Str(scscf))
	case 2: // REGISTRATION_AND_CAPABILITIES
		return h.exp(req, d.ExpFirstRegistration).Add(h.serverCapabilities(sub, mem))
	}
	if scscf != "" && registered(st, impu) != "" {
		return h.exp(req, d.ExpSubsequentRegistration).Add(d.ServerName.Str(scscf))
	}
	if scscf != "" {
		return h.exp(req, d.ExpSubsequentRegistration).Add(d.ServerName.Str(scscf))
	}
	return h.exp(req, d.ExpFirstRegistration).Add(h.serverCapabilities(sub, mem))
}

// --- MAR/MAA (TS 29.228 §6.3.1) ---------------------------------------------------

func allowedScheme(sub *model.Subscriber, scheme string) bool {
	if len(sub.IMS.AuthSchemes) == 0 {
		return scheme == SchemeAKAv1 || scheme == SchemeAKAv2
	}
	for _, s := range sub.IMS.AuthSchemes {
		if strings.EqualFold(s, scheme) {
			return true
		}
	}
	return false
}

func (h *Cx) mar(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
	impi, impu := req.UserNameValue(), req.Str(d.PublicIdentity)
	sub, mem, code := h.resolve(ctx, p, impi, impu)
	if code != 0 {
		return h.exp(req, code)
	}
	item := req.Find(d.SIPAuthDataItem)
	scheme := item.Child(d.SIPAuthenticationScheme).String()
	if scheme == "" || scheme == SchemeUnknown {
		scheme = SchemeAKAv1
		if len(sub.IMS.AuthSchemes) > 0 {
			scheme = sub.IMS.AuthSchemes[0]
		}
	}
	if !allowedScheme(sub, scheme) {
		return h.exp(req, d.ExpErrorAuthSchemeNotSupported)
	}
	if server := req.Str(d.ServerName); server != "" {
		st, _ := h.c.Store.IMSState(ctx, sub.IMSI)
		if st == nil || st.SCSCFName == "" || !anyRegistered(st) {
			h.c.UpdateIMSState(ctx, sub, func(s *model.IMSState) {
				s.SCSCFName, s.SCSCFHost, s.SCSCFRealm, s.AuthScheme = server, req.OriginHostValue(), req.OriginRealmValue(), scheme
			})
		}
	}
	a := h.ok(req).Add(d.UserName.Str(sub.IMS.IMPI), d.PublicIdentity.StrIf(impu))
	switch scheme {
	case SchemeAKAv1, SchemeAKAv2:
		if az := item.Child(d.SIPAuthorization).Bytes(); len(az) == 30 {
			if err := h.c.Resync(ctx, sub, az[:16], az[16:]); err != nil {
				return h.exp(req, d.ExpAuthenticationDataUnavailable)
			}
		}
		n := int(req.U32(d.SIPNumberAuthItems))
		avs, err := h.c.GenerateVectors(ctx, sub, n, core.VecIMS, core.VectorOpts{OriginHost: req.OriginHostValue()})
		if err != nil {
			if errors.Is(err, core.ErrNoKeys) {
				return h.exp(req, d.ExpAuthenticationDataUnavailable)
			}
			return h.result(req, d.ResultUnableToComply)
		}
		a.Add(d.SIPNumberAuthItems.U32(uint32(len(avs))))
		for i, av := range avs {
			a.Add(d.SIPAuthDataItem.Group(d.SIPItemNumber.U32(uint32(i+1)), d.SIPAuthenticationScheme.Str(scheme),
				d.SIPAuthenticate.Raw(append(append([]byte(nil), av.RAND...), av.AUTN...)),
				d.SIPAuthorization.Raw(av.XRES), d.ConfidentialityKey.Raw(av.CK), d.IntegrityKey.Raw(av.IK)))
		}
	case SchemeSIPDigest, SchemeDigestMD5:
		sec, err := h.c.Store.GetSecrets(ctx, sub.IMSI)
		if err != nil || sec.DigestPassword == "" {
			return h.exp(req, d.ExpAuthenticationDataUnavailable)
		}
		realm := mem.IMSDomain
		ha1 := md5.Sum([]byte(sub.IMS.IMPI + ":" + realm + ":" + sec.DigestPassword))
		a.Add(d.SIPNumberAuthItems.U32(1), d.SIPAuthDataItem.Group(d.SIPItemNumber.U32(1), d.SIPAuthenticationScheme.Str(scheme),
			d.SIPDigestAuthenticate.Group(d.DigestRealm.Str(realm), d.DigestAlgorithm.Str("MD5"), d.DigestQoP.Str("auth"),
				d.DigestHA1.Str(hex.EncodeToString(ha1[:])))))
	default:
		return h.exp(req, d.ExpErrorAuthSchemeNotSupported)
	}
	h.c.Metrics.Series.Add("mar", 1)
	return a
}

func anyRegistered(st *model.IMSState) bool {
	for _, v := range st.Registrations {
		if v == "registered" {
			return true
		}
	}
	return false
}

// --- SAR/SAA (TS 29.228 §6.1.2) ---------------------------------------------------

func (h *Cx) sar(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
	impi, impu := req.UserNameValue(), req.Str(d.PublicIdentity)
	sub, mem, code := h.resolve(ctx, p, impi, impu)
	if code != 0 {
		return h.exp(req, code)
	}
	sat := req.U32(d.ServerAssignmentType)
	server := req.Str(d.ServerName)
	if h.c.Metrics != nil {
		h.c.Metrics.IMSRegistrations.WithLabelValues(mem.ID, satName(sat)).Inc()
	}
	set := ims.ImplicitSet(sub, impu)
	if impu == "" || len(set) == 0 {
		set = sub.IMS.IMPUs
	}
	userData := func(a *d.Message) *d.Message {
		return a.Add(d.CxUserData.Raw([]byte(ims.Subscription(sub, set, h.loader(ctx)))), chargingInformation(mem))
	}
	now := time.Now().UTC()
	mark := func(state string) {
		h.c.UpdateIMSState(ctx, sub, func(s *model.IMSState) {
			if server != "" {
				s.SCSCFName, s.SCSCFHost, s.SCSCFRealm = server, req.OriginHostValue(), req.OriginRealmValue()
			}
			for _, u := range set {
				s.Registrations[model.NormalizeIMPU(u.URI)] = state
			}
			if state == "registered" {
				s.RegisteredAt = &now
			}
		})
	}
	clear := func(keepName bool) {
		h.c.UpdateIMSState(ctx, sub, func(s *model.IMSState) {
			for _, u := range set {
				if keepName {
					s.Registrations[model.NormalizeIMPU(u.URI)] = "unregistered"
				} else {
					delete(s.Registrations, model.NormalizeIMPU(u.URI))
				}
			}
			if !keepName && len(s.Registrations) == 0 {
				s.SCSCFName, s.SCSCFHost, s.SCSCFRealm = "", "", ""
			}
		})
	}
	a := h.ok(req).Add(d.UserName.Str(sub.IMS.IMPI))
	if u, wc := sub.IMPUFor(impu); wc {
		a.Add(d.WildcardedPSI.Str(u.Wildcard))
	}
	// SAR-Flags P-CSCF-Restoration-Indication (TS 29.229 §6.3.62).
	if req.U32(d.SARFlags)&1 != 0 {
		h.c.Log.Info("S-CSCF requests P-CSCF restoration", "imsi", sub.IMSI, "scscf", server)
		go func(imsi string) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if _, err := h.c.RestorePCSCF(ctx, imsi, "S-CSCF "+server); err != nil {
				h.c.Log.Warn("P-CSCF restoration failed", "imsi", imsi, "err", err)
			}
		}(sub.IMSI)
	}
	switch sat {
	case satRegistration, satReRegistration:
		mark("registered")
		if sat == satRegistration || req.U32(d.UserDataAlreadyAvailable) == 0 {
			userData(a)
		}
		h.c.Metrics.Series.Add("ims_reg", 1)
		if h.c.Sh != nil {
			go h.c.Sh.NotifyChange(context.Background(), sub, 11, "") // IMSUserState
		}
		if sat == satRegistration {
			h.c.Emit(ctx, model.Event{Type: "ims.register", IMSI: sub.IMSI, MemberID: sub.MemberID, Interface: "Cx", Node: server,
				Data: map[string]any{"impu": impu}})
		}
	case satUnregisteredUser:
		st, _ := h.c.Store.IMSState(ctx, sub.IMSI)
		if registered(st, impu) != "registered" {
			mark("unregistered")
		}
		userData(a)
	case satNoAssignment:
		st, _ := h.c.Store.IMSState(ctx, sub.IMSI)
		if st == nil || !strings.EqualFold(st.SCSCFName, server) {
			return h.result(req, d.ResultUnableToComply)
		}
		userData(a)
	case satTimeoutDeregistration, satUserDeregistration, satAdministrativeDereg, satDeregistrationTooMuch:
		clear(false)
		if h.c.Sh != nil {
			go h.c.Sh.NotifyChange(context.Background(), sub, 11, "")
		}
		h.c.Emit(ctx, model.Event{Type: "ims.deregister", IMSI: sub.IMSI, MemberID: sub.MemberID, Interface: "Cx", Node: server,
			Data: map[string]any{"impu": impu, "reason": satName(sat)}})
	case satTimeoutDeregStoreName, satUserDeregStoreName:
		clear(true)
	case satAuthenticationFailure, satAuthenticationTimeout:
		st, _ := h.c.Store.IMSState(ctx, sub.IMSI)
		if st != nil && !anyRegistered(st) {
			h.c.UpdateIMSState(ctx, sub, func(s *model.IMSState) { s.SCSCFName, s.SCSCFHost, s.SCSCFRealm = "", "", "" })
		}
	default:
		return h.exp(req, d.ExpErrorInAssignmentType)
	}
	return a
}

func satName(t uint32) string {
	names := []string{"no_assignment", "registration", "re_registration", "unregistered_user", "timeout_deregistration",
		"user_deregistration", "timeout_dereg_store", "user_dereg_store", "administrative_deregistration",
		"authentication_failure", "authentication_timeout", "deregistration_too_much_data"}
	if int(t) < len(names) {
		return names[t]
	}
	return "other"
}

// --- LIR/LIA (TS 29.228 §6.2.1) ---------------------------------------------------

func (h *Cx) lir(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
	impu := req.Str(d.PublicIdentity)
	if impu == "" {
		impu = req.Str(d.WildcardedPSI)
	}
	sub, mem, code := h.resolve(ctx, p, "", impu)
	if code != 0 {
		return h.exp(req, code)
	}
	u, wc := sub.IMPUFor(impu)
	wild := func(a *d.Message) *d.Message {
		if wc && u != nil {
			a.Add(d.WildcardedPSI.Str(u.Wildcard))
		}
		return a
	}
	// Public service identities: inactive ones do not exist for routing,
	// and a PSI hosted by an AS is routed straight to it (TS 29.228 §6.2.1).
	if u != nil && u.PSI {
		if u.PSIInactive {
			return h.exp(req, d.ExpErrorUserUnknown)
		}
		if u.ASName != "" {
			return wild(h.ok(req).Add(d.ServerName.Str(u.ASName)))
		}
	}
	st, _ := h.c.Store.IMSState(ctx, sub.IMSI)
	if st != nil && st.SCSCFName != "" && registered(st, impu) != "" {
		return wild(h.ok(req).Add(d.ServerName.Str(st.SCSCFName)))
	}
	if req.Has(d.OriginatingRequest) || ims.HasUnregisteredServices(sub, impu, h.loader(ctx)) || u != nil && u.PSI {
		a := wild(h.exp(req, d.ExpUnregisteredService))
		if st != nil && st.SCSCFName != "" {
			return a.Add(d.ServerName.Str(st.SCSCFName))
		}
		return a.Add(h.serverCapabilities(sub, mem))
	}
	return h.exp(req, d.ExpErrorIdentityNotRegistered)
}

// --- HSS-initiated RTR and PPR -------------------------------------------------------

// ErrNotRegistered is returned when no S-CSCF is assigned.
var ErrNotRegistered = errors.New("subscriber has no S-CSCF assigned")

// Deregister sends Registration-Termination to the assigned S-CSCF.
func (h *Cx) Deregister(ctx context.Context, imsi string, reason uint32, info string) error {
	sub, err := h.c.Store.Subscriber(ctx, imsi)
	if err != nil {
		return err
	}
	st, err := h.c.Store.IMSState(ctx, imsi)
	if err != nil {
		return err
	}
	if st == nil || st.SCSCFHost == "" {
		return ErrNotRegistered
	}
	req := h.c.NewRequest(d.AppCx, d.CmdRegistrationTermination, st.SCSCFHost, st.SCSCFRealm)
	req.Add(d.UserName.Str(sub.IMS.IMPI))
	for impu := range st.Registrations {
		req.Add(d.PublicIdentity.Str(impu))
	}
	req.Add(d.DeregistrationReason.Group(d.ReasonCode.U32(reason), d.ReasonInfo.StrIf(info)))
	ans, err := h.c.Send(ctx, "RTR", req)
	if err != nil {
		return err
	}
	if !ans.Succeeded() {
		code, _, _ := ans.ResultCodes()
		return errors.New("RTR rejected with result " + itoa(code))
	}
	h.c.UpdateIMSState(ctx, sub, func(s *model.IMSState) {
		s.Registrations = map[string]string{}
		s.SCSCFName, s.SCSCFHost, s.SCSCFRealm = "", "", ""
	})
	return nil
}

// PushProfile sends Push-Profile with the current user data to the S-CSCF.
func (h *Cx) PushProfile(ctx context.Context, imsi string) error {
	sub, err := h.c.Store.Subscriber(ctx, imsi)
	if err != nil {
		return err
	}
	mem, err := h.c.Policy.Member(ctx, sub.MemberID)
	if err != nil {
		return err
	}
	st, err := h.c.Store.IMSState(ctx, imsi)
	if err != nil {
		return err
	}
	if st == nil || st.SCSCFHost == "" {
		return ErrNotRegistered
	}
	req := h.c.NewRequest(d.AppCx, d.CmdPushProfile, st.SCSCFHost, st.SCSCFRealm)
	req.Add(d.UserName.Str(sub.IMS.IMPI), d.CxUserData.Raw([]byte(ims.Subscription(sub, sub.IMS.IMPUs, h.loader(ctx)))), chargingInformation(mem))
	ans, err := h.c.Send(ctx, "PPR", req)
	if err != nil {
		return err
	}
	if !ans.Succeeded() {
		code, _, _ := ans.ResultCodes()
		return errors.New("PPR rejected with result " + itoa(code))
	}
	return nil
}

func itoa(v uint32) string {
	if v == 0 {
		return "0"
	}
	var b [10]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}
