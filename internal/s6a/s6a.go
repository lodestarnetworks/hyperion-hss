// Package s6a implements the HSS side of S6a/S6d (TS 29.272) and the S13
// Equipment Identity Register.
package s6a

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/core"
	d "lodestarnetworks.co.uk/hyperion/internal/diameter"
	"lodestarnetworks.co.uk/hyperion/internal/federation"
	"lodestarnetworks.co.uk/hyperion/internal/model"
	"lodestarnetworks.co.uk/hyperion/internal/store"
)

// ULR-Flags bits (TS 29.272 §7.3.7).
const (
	ulrSingleRegistration = 1 << 0
	ulrS6aIndicator       = 1 << 1
	ulrSkipSubscriberData = 1 << 2
	ulrGPRSIndicator      = 1 << 3
	ulrInitialAttach      = 1 << 5
)

// Cancellation-Type values (TS 29.272 §7.3.24).
const (
	CancelMMEUpdate              uint32 = 0
	CancelSGSNUpdate             uint32 = 1
	CancelSubscriptionWithdrawal uint32 = 2
	CancelUpdateIWF              uint32 = 3
	CancelInitialAttach          uint32 = 4
)

// S6a serves S6a/S6d and S13 requests and originates CLR/IDR/DSR/RSR.
type S6a struct{ c *core.Core }

// Register installs the handlers on the node and the procedures on core.
func Register(c *core.Core) *S6a {
	h := &S6a{c: c}
	app := d.AppSpec{ID: d.AppS6a, Vendor: d.Vendor3GPP}
	c.Node.Handle(app, d.CmdAuthenticationInfo, h.air)
	c.Node.Handle(app, d.CmdUpdateLocation, h.ulr)
	c.Node.Handle(app, d.CmdPurgeUE, h.pur)
	c.Node.Handle(app, d.CmdNotify, h.nor)
	c.Node.Handle(d.AppSpec{ID: d.AppS13, Vendor: d.Vendor3GPP}, d.CmdMEIdentityCheck, h.ecr)
	c.S6a = h
	return h
}

func (h *S6a) answer(req *d.Message, app uint32) *d.Message {
	a := req.Answer()
	a.Add(d.VendorSpecificApplicationID.Group(d.VendorID.U32(d.Vendor3GPP), d.AuthApplicationID.U32(app)))
	return a
}

func (h *S6a) ok(req *d.Message) *d.Message {
	return h.answer(req, req.AppID).Result(d.ResultSuccess).Add(d.AuthSessionState.U32(1))
}

func (h *S6a) exp(req *d.Message, code uint32) *d.Message {
	return h.answer(req, req.AppID).Experimental(d.Vendor3GPP, code).Add(d.AuthSessionState.U32(1))
}

func (h *S6a) result(req *d.Message, code uint32, failed ...*d.AVP) *d.Message {
	a := h.answer(req, req.AppID).Result(code).Add(d.AuthSessionState.U32(1))
	if len(failed) > 0 {
		a.Add(d.FailedAVP.Group(failed...))
	}
	return a
}

func (h *S6a) loadErr(req *d.Message, err error) *d.Message {
	switch {
	case errors.Is(err, core.ErrUnknownUser), errors.Is(err, core.ErrMemberSuspended):
		return h.exp(req, d.ExpErrorUserUnknown)
	case errors.Is(err, core.ErrNoKeys):
		return h.exp(req, d.ExpAuthenticationDataUnavailable)
	}
	h.c.Log.Error("S6a request failed", "cmd", d.CommandAbbrev(req.AppID, req.Code, true), "err", err)
	return h.result(req, d.ResultUnableToComply)
}

// Supported feature masks we honour (TS 29.272 §7.3.10).
var featureMask = map[uint32]uint32{
	1: 1<<0 | 1<<1 | 1<<2 | 1<<3 | 1<<4 | 1<<26 | 1<<27 | 1<<28 | 1<<29 | 1<<30 | 1<<31,
	2: 1<<0 | 1<<1,
}

func addFeatures(req, ans *d.Message) {
	for _, sf := range req.FindAll(d.SupportedFeatures) {
		if sf.Child(d.VendorID).Uint32() != d.Vendor3GPP {
			continue
		}
		id := sf.Child(d.FeatureListID).Uint32()
		if mask, ok := featureMask[id]; ok {
			ans.Add(d.SupportedFeatures.Group(d.VendorID.U32(d.Vendor3GPP), d.FeatureListID.U32(id),
				d.FeatureList.U32(sf.Child(d.FeatureList).Uint32()&mask)))
		}
	}
}

func (h *S6a) roamingMetric(dec federation.Decision, svc federation.Service) {
	if h.c.Metrics == nil || !dec.Roaming {
		return
	}
	res := "allowed"
	if !dec.Allowed {
		res = "denied"
	}
	visited := dec.Visited
	if visited == "" {
		visited = "plmn-" + dec.VisitedPLMN
	}
	h.c.Metrics.RoamingDecisions.WithLabelValues(dec.Home, visited, string(svc), res).Inc()
}

// --- Authentication-Information (AIR/AIA) -------------------------------------

func (h *S6a) air(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
	imsi := req.UserNameValue()
	if imsi == "" {
		return h.result(req, d.ResultMissingAVP, d.UserName.Str(""))
	}
	sub, mem, err := h.c.LoadOrProvision(ctx, imsi, "S6a")
	if err != nil {
		return h.loadErr(req, err)
	}
	eutran := req.Find(d.RequestedEUTRANAuthInfo)
	utran := req.Find(d.RequestedUTRANGERANAuthInfo)
	if eutran == nil && utran == nil {
		return h.result(req, d.ResultMissingAVP, d.RequestedEUTRANAuthInfo.Group())
	}
	plmnB := req.Find(d.VisitedPLMNID).Bytes()
	visited := core.PLMNString(plmnB)
	if eutran != nil && visited == "" {
		return h.result(req, d.ResultMissingAVP, d.VisitedPLMNID.Raw(nil))
	}
	if !h.c.PeerAllowsServingPLMN(ctx, p, visited) && !core.PeerAllowsMember(p, mem.ID) {
		return h.exp(req, d.ExpErrorUserUnknown)
	}
	svc := federation.ServiceData
	if eutran != nil && (!sub.EPS.Enabled || !mem.Services.EPS) {
		return h.exp(req, d.ExpErrorUnknownEPSSubscription)
	}
	if eutran == nil {
		svc = federation.ServiceLegacy
		if !mem.Services.Legacy {
			return h.exp(req, d.ExpErrorUnknownEPSSubscription)
		}
	}
	dec := h.c.Policy.CheckAccess(ctx, sub, mem, visited, svc)
	h.roamingMetric(dec, svc)
	if !dec.Allowed {
		h.c.Log.Info("authentication refused by federation policy", "imsi", imsi, "visited", visited, "reason", dec.Reason)
		return h.exp(req, d.ExpErrorRoamingNotAllowed)
	}
	origin := req.OriginHostValue()
	var vecs []*d.AVP
	gen := func(info *d.AVP, typ core.VectorType) *d.Message {
		if rs := info.Child(d.ReSynchronizationInfo).Bytes(); len(rs) == 30 {
			if err := h.c.Resync(ctx, sub, rs[:16], rs[16:]); err != nil {
				return h.exp(req, d.ExpAuthenticationDataUnavailable)
			}
		}
		n := int(info.Child(d.NumberOfRequestedVectors).Uint32())
		avs, err := h.c.GenerateVectors(ctx, sub, n, typ, core.VectorOpts{PLMN: plmnB, OriginHost: origin})
		if err != nil {
			return h.loadErr(req, err)
		}
		for i, av := range avs {
			item := d.ItemNumber.U32(uint32(i + 1))
			if typ == core.VecEUTRAN {
				vecs = append(vecs, d.EUTRANVector.Group(item, d.RAND.Raw(av.RAND), d.XRES.Raw(av.XRES), d.AUTN.Raw(av.AUTN), d.KASME.Raw(av.KASME)))
			} else {
				vecs = append(vecs, d.UTRANVector.Group(item, d.RAND.Raw(av.RAND), d.XRES.Raw(av.XRES), d.AUTN.Raw(av.AUTN),
					d.ConfidentialityKey.Raw(av.CK), d.IntegrityKey.Raw(av.IK)))
			}
		}
		return nil
	}
	if eutran != nil {
		if a := gen(eutran, core.VecEUTRAN); a != nil {
			return a
		}
	}
	if utran != nil && mem.Services.Legacy {
		if a := gen(utran, core.VecUTRAN); a != nil {
			return a
		}
	}
	a := h.ok(req)
	addFeatures(req, a)
	a.Add(d.AuthenticationInfo.Group(vecs...))
	if req.U32(d.AIRFlags)&1 != 0 && sub.EPS.UEUsageType != nil {
		a.Add(d.UEUsageType.U32(*sub.EPS.UEUsageType))
	}
	h.c.Metrics.Series.Add("air", 1)
	return a
}

// --- Update-Location (ULR/ULA) -------------------------------------------------

var ratRestriction = map[uint32]string{
	1000: "utran", 1001: "geran", 1002: "gan", 1003: "hspa_evolution", 1004: "wb_eutran",
	1005: "nb_iot", 1006: "nr_5gs", 1007: "lte_m",
}

var accessRestrictionBits = map[string]uint32{
	"utran": 1 << 0, "geran": 1 << 1, "gan": 1 << 2, "hspa_evolution": 1 << 3, "wb_eutran": 1 << 4,
	"ho_non3gpp": 1 << 5, "nb_iot": 1 << 6, "enhanced_coverage": 1 << 7, "nr_secondary": 1 << 8,
	"unlicensed_secondary": 1 << 9, "nr_5gs": 1 << 10, "lte_m": 1 << 11, "wb_eutran_except_ltem": 1 << 12,
}

// AccessRestrictionsFromBits names the bits of an Access-Restriction-Data value.
func AccessRestrictionsFromBits(v uint32) []string {
	var out []string
	for name, bit := range accessRestrictionBits {
		if v&bit != 0 {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// AccessRestrictionNames lists the supported access restriction keywords.
func AccessRestrictionNames() []string {
	out := make([]string, 0, len(accessRestrictionBits))
	for k := range accessRestrictionBits {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func accessRestriction(sub *model.Subscriber, mem *model.Member) uint32 {
	var v uint32
	for _, r := range sub.EPS.AccessRestrictions {
		v |= accessRestrictionBits[r]
	}
	if !mem.Services.Legacy {
		v |= accessRestrictionBits["utran"] | accessRestrictionBits["geran"]
	}
	if !mem.Services.NonEPC || !sub.NonEPC {
		v |= accessRestrictionBits["ho_non3gpp"]
	}
	if !mem.Services.FiveG {
		v |= accessRestrictionBits["nr_5gs"]
	}
	return v
}

func (h *S6a) ulr(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
	imsi := req.UserNameValue()
	if imsi == "" {
		return h.result(req, d.ResultMissingAVP, d.UserName.Str(""))
	}
	flags := req.U32(d.ULRFlags)
	isMME := flags&ulrS6aIndicator != 0
	node := "sgsn"
	if isMME {
		node = "mme"
	}
	sub, mem, err := h.c.Load(ctx, imsi)
	if err != nil {
		return h.loadErr(req, err)
	}
	visitedB := req.Find(d.VisitedPLMNID).Bytes()
	visited := core.PLMNString(visitedB)
	if visited == "" {
		return h.result(req, d.ResultMissingAVP, d.VisitedPLMNID.Raw(nil))
	}
	if !h.c.PeerAllowsServingPLMN(ctx, p, visited) {
		h.c.Log.Warn("peer claimed a PLMN outside its member scope", "peer", p.Host(), "plmn", visited)
		return h.exp(req, d.ExpErrorRoamingNotAllowed)
	}
	metric := func(res string, roaming bool) {
		if h.c.Metrics != nil {
			r := "false"
			if roaming {
				r = "true"
			}
			h.c.Metrics.LocationUpdates.WithLabelValues(mem.ID, node, res, r).Inc()
		}
	}
	svc := federation.ServiceData
	if !isMME && !mem.Services.EPS {
		svc = federation.ServiceLegacy
	}
	if !sub.EPS.Enabled || (isMME && !mem.Services.EPS) || (!isMME && !mem.Services.EPS && !mem.Services.Legacy) {
		metric("unknown_eps_subscription", false)
		a := h.exp(req, d.ExpErrorUnknownEPSSubscription)
		if !isMME {
			a.Add(d.ErrorDiagnostic.U32(1)) // NO_GPRS_DATA_SUBSCRIBED
		}
		return a
	}
	rat := req.U32(d.RATType)
	if name, ok := ratRestriction[rat]; ok && accessRestriction(sub, mem)&accessRestrictionBits[name] != 0 {
		metric("rat_not_allowed", false)
		return h.exp(req, d.ExpErrorRATNotAllowed)
	}
	if lock := sub.IMEILock; lock != "" {
		if imei := req.Path(d.TerminalInformation, d.IMEI).String(); imei != "" && !strings.HasPrefix(imei, lock) {
			h.c.Log.Warn("IMEI lock mismatch", "imsi", imsi, "imei", imei)
			metric("imei_lock", false)
			return h.result(req, d.ResultAuthorizationRejected)
		}
	}
	dec := h.c.Policy.CheckAccess(ctx, sub, mem, visited, svc)
	h.roamingMetric(dec, svc)
	if !dec.Allowed {
		h.c.Log.Info("location update refused by federation policy", "imsi", imsi, "visited", visited, "reason", dec.Reason)
		metric("roaming_not_allowed", true)
		return h.exp(req, d.ExpErrorRoamingNotAllowed)
	}
	origin, originRealm := req.OriginHostValue(), req.OriginRealmValue()
	now := time.Now().UTC()
	type prev struct{ host, realm string }
	var oldMME, oldSGSN prev
	st := h.c.UpdateEPSState(ctx, sub, func(st *model.EPSState) {
		if isMME {
			if !st.PurgedMME {
				oldMME = prev{st.MMEHost, st.MMERealm}
			}
			st.MMEHost, st.MMERealm, st.MMEUpdatedAt, st.PurgedMME = origin, originRealm, &now, false
			if n := req.Find(d.MMENumberForMTSMS); n != nil {
				st.MMENumberForMTSMS = core.DecodeTBCD(n.Bytes())
			}
			if r := req.Find(d.SMSRegisterRequest); r != nil {
				st.SMSInMME = r.Uint32() != 1 && mem.Services.SMS && sub.SMS.Enabled
			}
			if flags&ulrSingleRegistration != 0 && st.SGSNHost != "" {
				oldSGSN = prev{st.SGSNHost, st.SGSNRealm}
				st.SGSNHost, st.SGSNRealm, st.SGSNNumber = "", "", ""
			}
		} else {
			if !st.PurgedSGSN {
				oldSGSN = prev{st.SGSNHost, st.SGSNRealm}
			}
			st.SGSNHost, st.SGSNRealm, st.SGSNUpdatedAt, st.PurgedSGSN = origin, originRealm, &now, false
			if n := req.Find(d.SGSNNumber); n != nil {
				st.SGSNNumber = core.DecodeTBCD(n.Bytes())
			}
		}
		st.VisitedPLMN, st.RATType, st.ULRFlags = visited, rat, flags
		if ti := req.Find(d.TerminalInformation); ti != nil {
			st.IMEI, st.SoftwareVersion = ti.Child(d.IMEI).String(), ti.Child(d.SoftwareVersion).String()
			h.c.SeenIMEI(ctx, sub.IMSI, st.IMEI, st.SoftwareVersion, "s6a", "")
		}
		if x := req.Find(d.UESRVCCCapability); x != nil {
			v := x.Uint32() == 1
			st.UESRVCC = &v
		}
		if x := req.Find(d.HomogeneousSupportIMSVoPS); x != nil {
			v := x.Uint32()
			st.IMSVoPS = &v
		}
		for _, aa := range req.FindAll(d.ActiveAPN) {
			st.ActiveAPNs = upsertActiveAPN(st.ActiveAPNs, activeAPNFrom(aa))
		}
	})
	if st == nil {
		return h.result(req, d.ResultUnableToComply)
	}
	if isMME && oldMME.host != "" && !strings.EqualFold(oldMME.host, origin) {
		ct := CancelMMEUpdate
		if flags&ulrInitialAttach != 0 {
			ct = CancelInitialAttach
		}
		h.cancelAsync(imsi, oldMME.host, oldMME.realm, ct, true, false)
	}
	if oldSGSN.host != "" && !strings.EqualFold(oldSGSN.host, origin) {
		ct := CancelSGSNUpdate
		if isMME {
			ct = CancelMMEUpdate
		}
		h.cancelAsync(imsi, oldSGSN.host, oldSGSN.realm, ct, false, false)
	}
	a := h.ok(req)
	ulaFlags := uint32(1) // Separation-Indication
	if isMME && st.SMSInMME {
		ulaFlags |= 2 // MME-Registered-for-SMS
	}
	a.Add(d.ULAFlags.U32(ulaFlags))
	addFeatures(req, a)
	if flags&ulrSkipSubscriberData == 0 {
		sd, err := h.subscriptionData(ctx, sub, mem, dec, isMME, !isMME || flags&ulrGPRSIndicator != 0)
		if err != nil {
			h.c.Log.Error("build subscription data", "imsi", imsi, "err", err)
			return h.result(req, d.ResultUnableToComply)
		}
		a.Add(sd)
	}
	metric("success", dec.Roaming)
	h.c.Metrics.Series.Add("ulr", 1)
	h.c.Emit(ctx, model.Event{Type: "location.update", IMSI: imsi, MemberID: mem.ID, Interface: "S6a", Node: p.Host(),
		Data: map[string]any{"node": node, "visited_plmn": visited, "roaming": dec.Roaming}})
	if (st.MNRF || len(st.MWD) > 0) && h.c.S6c != nil {
		go h.c.S6c.AlertServiceCentres(context.Background(), imsi)
	}
	return a
}

func activeAPNFrom(aa *d.AVP) model.ActiveAPN {
	x := model.ActiveAPN{ContextID: aa.Child(d.ContextIdentifier).Uint32(), APN: aa.Child(d.ServiceSelection).String()}
	if mip := aa.Child(d.MIP6AgentInfo); mip != nil {
		x.PGWHost = mip.Path(d.MIPHomeAgentHost, d.DestinationHost).String()
		x.PGWRealm = mip.Path(d.MIPHomeAgentHost, d.DestinationRealm).String()
		if ip := mip.Child(d.MIPHomeAgentAddress).Address(); ip != nil {
			x.PGWAddress = ip.String()
		}
	}
	return x
}

func upsertActiveAPN(list []model.ActiveAPN, a model.ActiveAPN) []model.ActiveAPN {
	for i := range list {
		if list[i].ContextID == a.ContextID && a.ContextID != 0 || a.APN != "" && strings.EqualFold(list[i].APN, a.APN) {
			list[i] = a
			return list
		}
	}
	return append(list, a)
}

// --- Subscription-Data ---------------------------------------------------------

const maxU32 = uint64(^uint32(0))

func ambr(ul, dl uint64) *d.AVP {
	clamp := func(v uint64) uint32 {
		if v > maxU32 {
			return uint32(maxU32)
		}
		return uint32(v)
	}
	g := []*d.AVP{d.MaxRequestedBandwidthUL.U32(clamp(ul)), d.MaxRequestedBandwidthDL.U32(clamp(dl))}
	if ul > maxU32 {
		g = append(g, d.ExtendedMaxRequestedBWUL.U32(uint32(ul/1000)))
	}
	if dl > maxU32 {
		g = append(g, d.ExtendedMaxRequestedBWDL.U32(uint32(dl/1000)))
	}
	return d.AMBR.Group(g...)
}

func boolEnum(v bool) uint32 {
	if v {
		return 1
	}
	return 0
}

var pdnTypes = map[string]uint32{"ipv4": 0, "ipv6": 1, "ipv4v6": 2, "ipv4_or_ipv6": 3, "non_ip": 4, "ethernet": 4}

func odbBits(sub *model.Subscriber) uint32 {
	var v uint32
	b := sub.Barring
	if b.AllPacket || sub.Status == "barred" {
		v |= 1 << 0
	}
	if b.RoamerHPLMNAP {
		v |= 1 << 1
	}
	if b.RoamerVPLMNAP {
		v |= 1 << 2
	}
	if b.AllOutgoing {
		v |= 1 << 3
	}
	if b.International {
		v |= 1 << 4
	}
	return v
}

func (h *S6a) apnProfiles(ctx context.Context, sub *model.Subscriber) ([]*model.APNProfile, error) {
	var out []*model.APNProfile
	for _, id := range sub.EPS.APNs {
		p, err := store.Get[model.APNProfile](ctx, h.c.Store, id)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				h.c.Log.Warn("subscriber references missing APN profile", "imsi", sub.IMSI, "apn_profile", id)
				continue
			}
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

func pgwInfo(p *model.APNProfile) *d.AVP {
	if p.PGWHost == "" && p.PGWAddress == "" {
		return nil
	}
	var g []*d.AVP
	if ip := net.ParseIP(p.PGWAddress); ip != nil {
		g = append(g, d.MIPHomeAgentAddress.Addr(ip))
	}
	if p.PGWHost != "" {
		realm := p.PGWRealm
		if realm == "" {
			if _, r, ok := strings.Cut(p.PGWHost, "."); ok {
				realm = r
			}
		}
		g = append(g, d.MIPHomeAgentHost.Group(d.DestinationRealm.Str(realm), d.DestinationHost.Str(p.PGWHost)))
	}
	return d.MIP6AgentInfo.Group(g...)
}

// subscriptionData builds the Subscription-Data AVP (TS 29.272 §7.3.2).
func (h *S6a) subscriptionData(ctx context.Context, sub *model.Subscriber, mem *model.Member, dec federation.Decision, eps, gprs bool) (*d.AVP, error) {
	var g []*d.AVP
	odb := odbBits(sub)
	status := uint32(0)
	if odb != 0 {
		status = 1
	}
	g = append(g, d.SubscriberStatus.U32(status))
	if sub.MSISDN != "" {
		g = append(g, d.MSISDN.Raw(core.EncodeTBCD(sub.MSISDN)))
	}
	if len(sub.AMSISDNs) > 0 {
		g = append(g, d.AMSISDN.Raw(core.EncodeTBCD(sub.AMSISDNs[0])))
	}
	if sub.EPS.STNSR != "" {
		g = append(g, d.STNSR.Raw(core.EncodeTBCD(sub.EPS.STNSR)))
	}
	if sub.EPS.ICSIndicator != nil {
		g = append(g, d.ICSIndicator.U32(boolEnum(*sub.EPS.ICSIndicator)))
	}
	nam := uint32(2) // ONLY_PACKET
	if sub.EPS.NetworkAccessMode == "packet_and_circuit" {
		nam = 0
	}
	g = append(g, d.NetworkAccessMode.U32(nam))
	if odb != 0 {
		g = append(g, d.OperatorDeterminedBarring.U32(odb))
	}
	if sub.Barring.HPLMNSpecific != 0 {
		g = append(g, d.HPLMNODB.U32(sub.Barring.HPLMNSpecific))
	}
	g = append(g, d.AccessRestrictionData.U32(accessRestriction(sub, mem)))
	if cc := sub.EPS.ChargingCharacteristics; cc != "" {
		g = append(g, d.ChargingCharacteristics.Str(cc))
	}
	g = append(g, ambr(sub.EPS.AMBRUL, sub.EPS.AMBRDL))
	profiles, err := h.apnProfiles(ctx, sub)
	if err != nil {
		return nil, err
	}
	if eps && len(profiles) > 0 {
		g = append(g, h.apnConfigurationProfile(sub, mem, dec, profiles))
	}
	if sub.EPS.RFSP != 0 {
		g = append(g, d.RATFrequencySelectionPriorityID.U32(sub.EPS.RFSP))
	}
	if gprs && mem.Services.Legacy && len(profiles) > 0 {
		g = append(g, gprsSubscriptionData(sub, dec, profiles))
	}
	if sub.EPS.PeriodicTAUTimer != 0 {
		g = append(g, d.SubscribedPeriodicRAUTAUTimer.U32(sub.EPS.PeriodicTAUTimer))
	}
	if sub.EPS.MPSPriority {
		g = append(g, d.MPSPriority.U32(3))
	}
	if sub.EPS.RelayNode {
		g = append(g, d.RelayNodeIndicator.U32(1))
	}
	if sub.EPS.UEUsageType != nil {
		g = append(g, d.UEUsageType.U32(*sub.EPS.UEUsageType))
	}
	if sub.EPS.CoreNetworkRestrictions != 0 {
		g = append(g, d.CoreNetworkRestrictions.U32(sub.EPS.CoreNetworkRestrictions))
	}
	return d.SubscriptionData.Group(g...), nil
}

// APNConfigurations returns APN-Configuration AVPs and the default context
// identifier for a subscriber (shared with SWx Non-3GPP-User-Data).
func (h *S6a) APNConfigurations(ctx context.Context, sub *model.Subscriber, mem *model.Member, dec federation.Decision) ([]*d.AVP, uint32, error) {
	profiles, err := h.apnProfiles(ctx, sub)
	if err != nil || len(profiles) == 0 {
		return nil, 0, err
	}
	prof := h.apnConfigurationProfile(sub, mem, dec, profiles)
	return prof.ChildrenOf(d.APNConfiguration), prof.Child(d.ContextIdentifier).Uint32(), nil
}

func (h *S6a) apnConfigurationProfile(sub *model.Subscriber, mem *model.Member, dec federation.Decision, profiles []*model.APNProfile) *d.AVP {
	defCtx := profiles[0].ContextID
	var cfgs []*d.AVP
	for _, p := range profiles {
		if p.ID == sub.EPS.DefaultAPN {
			defCtx = p.ContextID
		}
		vplmnDyn := p.VPLMNDynamicAddressAllowed || (dec.Roaming && dec.LocalBreakout)
		pc, pv := uint32(1), uint32(1)
		if p.PreemptionCapability {
			pc = 0
		}
		if p.PreemptionVulnerability {
			pv = 0
		}
		c := []*d.AVP{d.ContextIdentifier.U32(p.ContextID)}
		if ip := net.ParseIP(sub.EPS.StaticIPs[p.ID]); ip != nil {
			c = append(c, d.ServedPartyIPAddress.Addr(ip))
		}
		c = append(c,
			d.PDNType.U32(pdnTypes[p.PDNType]),
			d.ServiceSelection.Str(p.APN),
			d.EPSSubscribedQoSProfile.Group(d.QoSClassIdentifier.U32(p.QCI),
				d.AllocationRetentionPrio.Group(d.PriorityLevel.U32(p.ARPPriority), d.PreemptionCapability.U32(pc), d.PreemptionVulnerability.U32(pv))),
			d.VPLMNDynamicAddressAllowed.U32(boolEnum(vplmnDyn)),
			pgwInfo(p),
		)
		alloc := uint32(1) // DYNAMIC
		if p.PGWAllocation == "static" {
			alloc = 0
		}
		c = append(c, d.PDNGWAllocationType.U32(alloc))
		if p.ChargingCharacteristics != "" {
			c = append(c, d.ChargingCharacteristics.Str(p.ChargingCharacteristics))
		}
		c = append(c, ambr(p.AMBRUL, p.AMBRDL))
		// Remaining AVPs follow the TS 29.272 §7.3.35 grammar order.
		if p.PDNType == "non_ip" {
			c = append(c, d.NonIPPDNTypeIndicator.U32(1))
			if p.NIDDMechanism != nil {
				c = append(c, d.NonIPDataDeliveryMechanism.U32(*p.NIDDMechanism))
			}
			if p.SCEFID != "" {
				c = append(c, d.SCEFID.Str(p.SCEFID))
			}
			if p.SCEFRealm != "" {
				c = append(c, d.SCEFRealm.Str(p.SCEFRealm))
			}
		}
		if p.PreferredDataMode != nil {
			c = append(c, d.PreferredDataMode.U32(*p.PreferredDataMode))
		}
		if p.RDSIndicator != nil {
			c = append(c, d.RDSIndicator.U32(*p.RDSIndicator))
		}
		if p.Interworking5GS && sub.EPS.Interworking5GS && mem.Services.FiveG {
			c = append(c, d.Interworking5GSIndicator.U32(1))
		}
		if p.PDNType == "ethernet" {
			c = append(c, d.EthernetPDNTypeIndicator.U32(1))
		}
		cfgs = append(cfgs, d.APNConfiguration.Group(c...))
	}
	return d.APNConfigurationProfile.Group(append([]*d.AVP{d.ContextIdentifier.U32(defCtx), d.AllAPNConfigurationsIncludedIndicator.U32(0)}, cfgs...)...)
}

// defaultQoSSubscribed is an R99 interactive-class profile (TS 24.008 §10.5.6.5).
var defaultQoSSubscribed = []byte{0x23, 0x92, 0x1f, 0x73, 0x96, 0xfe, 0xfe, 0x74, 0x03, 0x00, 0x00}

func gprsSubscriptionData(sub *model.Subscriber, dec federation.Decision, profiles []*model.APNProfile) *d.AVP {
	var ctxs []*d.AVP
	for _, p := range profiles {
		var pdp, ext []byte
		switch p.PDNType {
		case "ipv4":
			pdp = []byte{0xf1, 0x21}
		case "ipv6":
			pdp = []byte{0xf1, 0x57}
		case "ipv4v6", "ipv4_or_ipv6":
			pdp, ext = []byte{0xf1, 0x21}, []byte{0xf1, 0x8d}
		default:
			continue
		}
		qos := defaultQoSSubscribed
		if b := decodeHex(p.QoSSubscribed); len(b) >= 3 {
			qos = b
		}
		c := []*d.AVP{d.ContextIdentifier.U32(p.ContextID), d.PDPType.Raw(pdp), d.QoSSubscribed.Raw(qos),
			d.VPLMNDynamicAddressAllowed.U32(boolEnum(p.VPLMNDynamicAddressAllowed || dec.Roaming && dec.LocalBreakout)),
			d.ServiceSelection.Str(p.APN)}
		if p.ChargingCharacteristics != "" {
			c = append(c, d.ChargingCharacteristics.Str(p.ChargingCharacteristics))
		}
		if ext != nil {
			c = append(c, d.ExtPDPType.Raw(ext))
		}
		c = append(c, ambr(p.AMBRUL, p.AMBRDL))
		ctxs = append(ctxs, d.PDPContext.Group(c...))
	}
	return d.GPRSSubscriptionData.Group(append([]*d.AVP{d.CompleteDataListIncludedIndicator.U32(0)}, ctxs...)...)
}

func decodeHex(s string) []byte {
	if len(s)%2 != 0 {
		return nil
	}
	out := make([]byte, len(s)/2)
	for i := range out {
		hi, lo := unhex(s[2*i]), unhex(s[2*i+1])
		if hi > 15 || lo > 15 {
			return nil
		}
		out[i] = hi<<4 | lo
	}
	return out
}

func unhex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10
	}
	return 255
}

// --- Purge-UE (PUR/PUA) and Notify (NOR/NOA) ------------------------------------

func (h *S6a) pur(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
	imsi := req.UserNameValue()
	sub, err := h.c.Store.Subscriber(ctx, imsi)
	if err != nil {
		return h.exp(req, d.ExpErrorUserUnknown)
	}
	origin := req.OriginHostValue()
	var pua uint32
	h.c.UpdateEPSState(ctx, sub, func(st *model.EPSState) {
		if strings.EqualFold(st.MMEHost, origin) {
			st.PurgedMME = true
			pua |= 1 // freeze M-TMSI
		}
		if strings.EqualFold(st.SGSNHost, origin) {
			st.PurgedSGSN = true
			pua |= 2 // freeze P-TMSI
		}
	})
	h.c.Emit(ctx, model.Event{Type: "purge", IMSI: imsi, MemberID: sub.MemberID, Interface: "S6a", Node: origin})
	return h.ok(req).Add(d.PUAFlags.U32(pua))
}

// NOR-Flags bits (TS 29.272 §7.3.49).
const (
	norReadyForSMSFromSGSN  = 1 << 2
	norUEReachableFromMME   = 1 << 3
	norUEReachableFromSGSN  = 1 << 5
	norReadyForSMSFromMME   = 1 << 6
	norRemoveMMESMSRegister = 1 << 9
)

func (h *S6a) nor(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
	imsi := req.UserNameValue()
	sub, err := h.c.Store.Subscriber(ctx, imsi)
	if err != nil {
		return h.exp(req, d.ExpErrorUserUnknown)
	}
	flags := req.U32(d.NORFlags)
	alert := false
	h.c.UpdateEPSState(ctx, sub, func(st *model.EPSState) {
		if ti := req.Find(d.TerminalInformation); ti != nil {
			st.IMEI, st.SoftwareVersion = ti.Child(d.IMEI).String(), ti.Child(d.SoftwareVersion).String()
			h.c.SeenIMEI(ctx, sub.IMSI, st.IMEI, st.SoftwareVersion, "s6a", "")
		}
		if x := req.Find(d.UESRVCCCapability); x != nil {
			v := x.Uint32() == 1
			st.UESRVCC = &v
		}
		if x := req.Find(d.HomogeneousSupportIMSVoPS); x != nil {
			v := x.Uint32()
			st.IMSVoPS = &v
		}
		if req.Has(d.ContextIdentifier) || req.Has(d.ServiceSelection) {
			a := model.ActiveAPN{ContextID: req.U32(d.ContextIdentifier), APN: req.Str(d.ServiceSelection)}
			if mip := req.Find(d.MIP6AgentInfo); mip != nil {
				a = activeAPNFrom(d.ActiveAPN.Group(d.ContextIdentifier.U32(a.ContextID), d.ServiceSelection.StrIf(a.APN), d.MIP6AgentInfo.Raw(mip.Data)))
				st.ActiveAPNs = upsertActiveAPN(st.ActiveAPNs, a)
			} else {
				st.ActiveAPNs = slices.DeleteFunc(st.ActiveAPNs, func(x model.ActiveAPN) bool {
					return a.ContextID != 0 && x.ContextID == a.ContextID || a.APN != "" && strings.EqualFold(x.APN, a.APN)
				})
			}
		}
		if flags&norRemoveMMESMSRegister != 0 {
			st.SMSInMME = false
		}
		reachable := req.Has(d.AlertReason) || flags&(norUEReachableFromMME|norUEReachableFromSGSN|norReadyForSMSFromMME|norReadyForSMSFromSGSN) != 0
		if reachable && (st.MNRF || len(st.MWD) > 0) {
			alert = true
			st.MNRF = false
		}
	})
	if alert && h.c.S6c != nil {
		go h.c.S6c.AlertServiceCentres(context.Background(), imsi)
	}
	return h.ok(req)
}

// --- HSS-initiated procedures ------------------------------------------------------

func (h *S6a) cancelAsync(imsi, host, realm string, ct uint32, mme, reattach bool) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := h.cancel(ctx, imsi, host, realm, ct, mme, reattach); err != nil {
			h.c.Log.Warn("Cancel-Location failed", "imsi", imsi, "node", host, "err", err)
		}
	}()
}

func (h *S6a) cancel(ctx context.Context, imsi, host, realm string, ct uint32, mme, reattach bool) error {
	req := h.c.NewRequest(d.AppS6a, d.CmdCancelLocation, host, realm)
	var clr uint32
	if mme {
		clr |= 1
	}
	if reattach {
		clr |= 2
	}
	req.Add(d.UserName.Str(imsi), d.CancellationType.U32(ct), d.CLRFlags.U32(clr))
	ans, err := h.c.Send(ctx, "CLR", req)
	if err != nil {
		return err
	}
	if !ans.Succeeded() {
		code, _, _ := ans.ResultCodes()
		return &ProcedureError{Procedure: "CLR", Code: code}
	}
	h.c.Log.Info("Cancel-Location sent", "imsi", imsi, "node", host, "type", ct)
	return nil
}

// ProcedureError reports a failed HSS-initiated procedure.
type ProcedureError struct {
	Procedure string
	Code      uint32
}

func (e *ProcedureError) Error() string {
	return e.Procedure + " rejected with result " + itoa(e.Code)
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

// ErrNotRegistered is returned when no serving node is registered.
var ErrNotRegistered = errors.New("subscriber is not registered with an MME or SGSN")

// CancelLocation cancels the registration at the serving MME and/or SGSN.
func (h *S6a) CancelLocation(ctx context.Context, imsi string, ct uint32, reattach bool) error {
	sub, err := h.c.Store.Subscriber(ctx, imsi)
	if err != nil {
		return err
	}
	st, err := h.c.Store.EPSState(ctx, imsi)
	if err != nil {
		return err
	}
	if st == nil || (st.MMEHost == "" && st.SGSNHost == "") {
		return ErrNotRegistered
	}
	var firstErr error
	if st.MMEHost != "" {
		if err := h.cancel(ctx, imsi, st.MMEHost, st.MMERealm, ct, true, reattach); err != nil {
			firstErr = err
		}
	}
	if st.SGSNHost != "" {
		if err := h.cancel(ctx, imsi, st.SGSNHost, st.SGSNRealm, ct, false, reattach); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if ct == CancelSubscriptionWithdrawal && firstErr == nil {
		h.c.UpdateEPSState(ctx, sub, func(st *model.EPSState) {
			st.MMEHost, st.MMERealm, st.SGSNHost, st.SGSNRealm, st.SMSInMME = "", "", "", "", false
			st.ActiveAPNs = nil
		})
	}
	return firstErr
}

// PushSubscription sends Insert-Subscriber-Data with the complete
// subscription to the serving MME/SGSN after a provisioning change.
func (h *S6a) PushSubscription(ctx context.Context, imsi string) error {
	sub, err := h.c.Store.Subscriber(ctx, imsi)
	if err != nil {
		return err
	}
	mem, err := h.c.Policy.Member(ctx, sub.MemberID)
	if err != nil {
		return err
	}
	st, err := h.c.Store.EPSState(ctx, imsi)
	if err != nil {
		return err
	}
	if st == nil || (st.MMEHost == "" || st.PurgedMME) && (st.SGSNHost == "" || st.PurgedSGSN) {
		return ErrNotRegistered
	}
	dec := h.c.Policy.CheckAccess(ctx, sub, mem, st.VisitedPLMN, federation.ServiceData)
	send := func(host, realm string, mme bool) error {
		sd, err := h.subscriptionData(ctx, sub, mem, dec, mme, !mme)
		if err != nil {
			return err
		}
		req := h.c.NewRequest(d.AppS6a, d.CmdInsertSubscriberData, host, realm)
		req.Add(d.UserName.Str(imsi), sd)
		ans, err := h.c.Send(ctx, "IDR", req)
		if err != nil {
			return err
		}
		if !ans.Succeeded() {
			code, _, _ := ans.ResultCodes()
			return &ProcedureError{Procedure: "IDR", Code: code}
		}
		if v := ans.Find(d.IMSVoiceOverPSSessionsSupported); v != nil {
			x := v.Uint32()
			h.c.UpdateEPSState(ctx, sub, func(st *model.EPSState) { st.IMSVoPS = &x })
		}
		return nil
	}
	if st.MMEHost != "" && !st.PurgedMME {
		if err := send(st.MMEHost, st.MMERealm, true); err != nil {
			return err
		}
	}
	if st.SGSNHost != "" && !st.PurgedSGSN {
		return send(st.SGSNHost, st.SGSNRealm, false)
	}
	return nil
}

// DeleteSubscriberData sends DSR (TS 29.272 §5.2.2.2) to the serving MME.
func (h *S6a) DeleteSubscriberData(ctx context.Context, imsi string, flags uint32, contextIDs []uint32) error {
	st, err := h.c.Store.EPSState(ctx, imsi)
	if err != nil {
		return err
	}
	if st == nil || st.MMEHost == "" || st.PurgedMME {
		return ErrNotRegistered
	}
	req := h.c.NewRequest(d.AppS6a, d.CmdDeleteSubscriberData, st.MMEHost, st.MMERealm)
	req.Add(d.UserName.Str(imsi), d.DSRFlags.U32(flags))
	for _, id := range contextIDs {
		req.Add(d.ContextIdentifier.U32(id))
	}
	ans, err := h.c.Send(ctx, "DSR", req)
	if err != nil {
		return err
	}
	if !ans.Succeeded() {
		code, _, _ := ans.ResultCodes()
		return &ProcedureError{Procedure: "DSR", Code: code}
	}
	return nil
}

// Reset sends RSR (TS 29.272 §5.2.4.1) to every MME/SGSN holding a member's
// subscribers so they re-synchronise data, e.g. after a restore from backup.
func (h *S6a) Reset(ctx context.Context, memberID string) (int, error) {
	mem, err := h.c.Policy.Member(ctx, memberID)
	if err != nil {
		return 0, err
	}
	states, _, err := store.List[model.EPSState](ctx, h.c.Store, store.Filter{Member: memberID})
	if err != nil {
		return 0, err
	}
	nodes := map[string]string{}
	for _, st := range states {
		if st.MMEHost != "" && !st.PurgedMME {
			nodes[st.MMEHost] = st.MMERealm
		}
		if st.SGSNHost != "" && !st.PurgedSGSN {
			nodes[st.SGSNHost] = st.SGSNRealm
		}
	}
	sent := 0
	for host, realm := range nodes {
		req := h.c.NewRequest(d.AppS6a, d.CmdReset, host, realm)
		for _, p := range mem.PLMNs {
			req.Add(d.UserID.Str(p.String()))
		}
		if _, err := h.c.Send(ctx, "RSR", req); err != nil {
			h.c.Log.Warn("Reset failed", "node", host, "err", err)
			continue
		}
		sent++
	}
	return sent, nil
}

// --- S13 ME-Identity-Check (ECR/ECA) ---------------------------------------------------

func (h *S6a) ecr(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
	imei := req.Path(d.TerminalInformation, d.IMEI).String()
	if imei == "" {
		return h.result(req, d.ResultMissingAVP, d.TerminalInformation.Group())
	}
	member, imsi := "", req.UserNameValue()
	if imsi != "" {
		if m := h.c.Policy.MemberForIMSI(ctx, imsi); m != nil {
			member = m.ID
		}
	}
	status := h.c.EquipmentStatus(ctx, member, imei, imsi)
	h.c.SeenIMEI(ctx, imsi, imei, req.Path(d.TerminalInformation, d.SoftwareVersion).String(), "s13", status)
	codes := map[string]uint32{"whitelisted": 0, "blacklisted": 1, "greylisted": 2}
	code, ok := codes[status]
	if !ok {
		return h.exp(req, d.ExpErrorEquipmentUnknown)
	}
	return h.ok(req).Add(d.EquipmentStatus.U32(code))
}

// IDR-Flags bit asking the MME/SGSN to restore the P-CSCF (TS 29.272 §7.3.103).
const idrPCSCFRestoration = 1 << 8

// RestorePCSCF sends IDR with the P-CSCF Restoration Request flag to the
// serving MME and SGSN, returning how many accepted it.
func (h *S6a) RestorePCSCF(ctx context.Context, imsi string) (int, error) {
	st, err := h.c.Store.EPSState(ctx, imsi)
	if err != nil {
		return 0, err
	}
	if st == nil || (st.MMEHost == "" || st.PurgedMME) && (st.SGSNHost == "" || st.PurgedSGSN) {
		return 0, ErrNotRegistered
	}
	n := 0
	var firstErr error
	send := func(host, realm string) {
		req := h.c.NewRequest(d.AppS6a, d.CmdInsertSubscriberData, host, realm)
		req.Add(d.UserName.Str(imsi), d.SubscriptionData.Group(), d.IDRFlags.U32(idrPCSCFRestoration))
		ans, err := h.c.Send(ctx, "IDR", req)
		switch {
		case err != nil:
		case !ans.Succeeded():
			code, _, _ := ans.ResultCodes()
			err = &ProcedureError{Procedure: "IDR", Code: code}
		default:
			n++
			return
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	if st.MMEHost != "" && !st.PurgedMME {
		send(st.MMEHost, st.MMERealm)
	}
	if st.SGSNHost != "" && !st.PurgedSGSN {
		send(st.SGSNHost, st.SGSNRealm)
	}
	if n > 0 {
		return n, nil
	}
	return 0, firstErr
}
