// Package pcrf implements a Policy and Charging Rules Function: Gx towards
// the PGW/PCEF (TS 29.212) and Rx towards the P-CSCF (TS 29.214), giving
// VoLTE and video calls dedicated GBR bearers.
package pcrf

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/config"
	"lodestarnetworks.co.uk/hyperion/internal/core"
	d "lodestarnetworks.co.uk/hyperion/internal/diameter"
	"lodestarnetworks.co.uk/hyperion/internal/model"
	"lodestarnetworks.co.uk/hyperion/internal/store"
)

// Config tunes policy decisions; it is the pcrf section of the HSS config.
type Config = config.PCRF

// DefaultConfig returns VoLTE-ready defaults (GSMA IR.92 QCI 1 voice, QCI 2 video).
func DefaultConfig() Config {
	return Config{Enabled: true, UplinkFlowMode: "flip", AudioQCI: 1, VideoQCI: 2, OtherQCI: 8, MediaARP: 2,
		RARTimeout: config.Duration{Duration: 3 * time.Second}, EmergencyAPNs: []string{"sos"}}
}

// PCRF serves Gx and Rx.
type PCRF struct {
	c       *core.Core
	cfg     Config
	allowV6 []*net.IPNet
}

// Run performs background work: restoring throttled sessions when a new
// fair usage period starts.
func (p *PCRF) Run(ctx context.Context) { p.sweep(ctx) }

// Register installs Gx and Rx handlers.
func Register(c *core.Core, cfg Config) *PCRF {
	if cfg.RARTimeout.Duration <= 0 {
		cfg.RARTimeout.Duration = 3 * time.Second
	}
	if cfg.AudioQCI == 0 {
		cfg.AudioQCI = 1
	}
	if cfg.VideoQCI == 0 {
		cfg.VideoQCI = 2
	}
	if cfg.OtherQCI == 0 {
		cfg.OtherQCI = 8
	}
	if cfg.MediaARP == 0 {
		cfg.MediaARP = 2
	}
	p := &PCRF{c: c, cfg: cfg}
	for _, s := range cfg.IPv6Prefixes {
		if _, n, err := net.ParseCIDR(s); err == nil {
			p.allowV6 = append(p.allowV6, n)
		}
	}
	gx := d.AppSpec{ID: d.AppGx, Vendor: d.Vendor3GPP}
	rx := d.AppSpec{ID: d.AppRx, Vendor: d.Vendor3GPP}
	c.Node.Handle(gx, d.CmdCreditControl, p.ccr)
	c.Node.Handle(rx, d.CmdAA, p.aar)
	c.Node.Handle(rx, d.CmdSessionTermination, p.str)
	return p
}

func answer(req *d.Message, app uint32) *d.Message {
	return req.Answer().Add(d.AuthApplicationID.U32(app))
}

// --- helpers ---------------------------------------------------------------------

func subscriptionIDs(req *d.Message) (imsi, msisdn string) {
	for _, s := range req.FindAll(d.SubscriptionID) {
		v := s.Child(d.SubscriptionIDData).String()
		switch s.Child(d.SubscriptionIDType).Uint32() {
		case 0:
			msisdn = strings.TrimPrefix(v, "+")
		case 1:
			imsi = v
		}
	}
	return
}

func ueIPv4(req *d.Message) string {
	if b := req.Find(d.FramedIPAddress).Bytes(); len(b) == 4 {
		return net.IP(b).String()
	}
	return ""
}

// ueIPv6Key returns the /64 covering a Framed-IPv6-Prefix (RFC 3162 encoding:
// reserved, prefix length, prefix bytes).
func ueIPv6Key(req *d.Message) (string, net.IP) {
	b := req.Find(d.FramedIPv6Prefix).Bytes()
	if len(b) < 3 {
		return "", nil
	}
	ip := make(net.IP, 16)
	copy(ip, b[2:])
	n := &net.IPNet{IP: ip.Mask(net.CIDRMask(64, 128)), Mask: net.CIDRMask(64, 128)}
	return n.String(), ip
}

func boolEnum(v bool) uint32 {
	if v {
		return 0 // ENABLED
	}
	return 1 // DISABLED
}

func clamp(v uint64) uint32 {
	if v > uint64(^uint32(0)) {
		return ^uint32(0)
	}
	return uint32(v)
}

func directionValue(s string) uint32 {
	switch s {
	case "downlink":
		return 1
	case "uplink":
		return 2
	case "bidirectional":
		return 3
	}
	return 0
}

// NormalizeFlow converts an Rx Flow-Description into Gx form and returns the
// Flow-Direction (1 downlink, 2 uplink).
func NormalizeFlow(desc, mode string) (string, uint32) {
	f := strings.Fields(desc)
	from, to := slices.Index(f, "from"), slices.Index(f, "to")
	if len(f) < 6 || from < 2 || to < from {
		return desc, 0
	}
	switch f[1] {
	case "out":
		return desc, 1
	case "in":
		if mode == "keep" {
			return desc, 2
		}
		src, dst := f[from+1:to], f[to+1:]
		out := append([]string{f[0], "out"}, f[2:from]...)
		out = append(append(append(append(out, "from"), dst...), "to"), src...)
		return strings.Join(out, " "), 2
	}
	return desc, 0
}

func ruleDefinition(name string, qci, arp uint32, pc, pv bool, mbrUL, mbrDL, gbrUL, gbrDL uint64, precedence, ratingGroup uint32, flows []model.RuleFlow, mode string, extra ...*d.AVP) *d.AVP {
	g := []*d.AVP{d.ChargingRuleName.Str(name)}
	for _, fl := range flows {
		desc, dir := fl.Description, directionValue(fl.Direction)
		if dir == 0 {
			desc, dir = NormalizeFlow(fl.Description, mode)
		}
		fi := []*d.AVP{d.FlowDescription.Str(desc)}
		if dir != 0 {
			fi = append(fi, d.FlowDirection.U32(dir))
		}
		g = append(g, d.FlowInformation.Group(fi...))
	}
	qos := []*d.AVP{d.QoSClassIdentifier.U32(qci)}
	if mbrUL > 0 || mbrDL > 0 {
		qos = append(qos, d.MaxRequestedBandwidthUL.U32(clamp(mbrUL)), d.MaxRequestedBandwidthDL.U32(clamp(mbrDL)))
	}
	if gbrUL > 0 || gbrDL > 0 {
		qos = append(qos, d.GuaranteedBitrateUL.U32(clamp(gbrUL)), d.GuaranteedBitrateDL.U32(clamp(gbrDL)))
	}
	qos = append(qos, d.AllocationRetentionPrio.Group(d.PriorityLevel.U32(arp), d.PreemptionCapability.U32(boolEnum(pc)), d.PreemptionVulnerability.U32(boolEnum(pv))))
	g = append(g, d.FlowStatus.U32(2), d.QoSInformation.Group(qos...), d.Precedence.U32(precedence))
	if ratingGroup != 0 {
		g = append(g, d.RatingGroup.U32(ratingGroup))
	}
	g = append(g, extra...)
	return d.ChargingRuleDefinition.Group(g...)
}

func (p *PCRF) lookupSubscriber(ctx context.Context, imsi, msisdn string) (*model.Subscriber, *model.Member, error) {
	if imsi == "" && msisdn != "" {
		sub, err := p.c.Store.SubscriberByMSISDN(ctx, msisdn)
		if err != nil {
			return nil, nil, core.ErrUnknownUser
		}
		imsi = sub.IMSI
	}
	return p.c.Load(ctx, imsi)
}

// dropSession removes a Gx session and any Rx sessions bound to it.
func (p *PCRF) dropSession(ctx context.Context, sess *model.PolicySession, notifyAF bool) {
	for _, rid := range sess.RxSessions {
		rx, err := store.Get[model.RxSession](ctx, p.c.Store, rid)
		if err != nil {
			continue
		}
		if notifyAF {
			go p.abortAF(rx)
		}
		_ = p.c.Store.Delete(ctx, rx)
	}
	_ = p.c.Store.Delete(ctx, sess)
}

// --- Gx -------------------------------------------------------------------------------

func (p *PCRF) ccr(ctx context.Context, peer *d.Peer, req *d.Message) *d.Message {
	reqType, reqNum := req.U32(d.CCRequestType), req.U32(d.CCRequestNumber)
	sid := req.SessionIDValue()
	a := func() *d.Message {
		return answer(req, d.AppGx)
	}
	finish := func(m *d.Message) *d.Message {
		return m.Add(d.CCRequestType.U32(reqType), d.CCRequestNumber.U32(reqNum))
	}
	switch reqType {
	case 1: // INITIAL_REQUEST
		if apn := strings.ToLower(req.Str(d.CalledStationID)); slices.Contains(p.cfg.EmergencyAPNs, apn) {
			return finish(p.emergency(ctx, req, a(), sid, apn))
		}
		imsi, msisdn := subscriptionIDs(req)
		sub, mem, err := p.lookupSubscriber(ctx, imsi, msisdn)
		if err != nil || !core.PeerAllowsMember(peer, mem.ID) {
			return finish(a().Result(d.ResultUserUnknown))
		}
		apn := strings.ToLower(req.Str(d.CalledStationID))
		var prof *model.APNProfile
		for _, id := range sub.EPS.APNs {
			if ap, err := store.Get[model.APNProfile](ctx, p.c.Store, id); err == nil && (strings.EqualFold(ap.APN, apn) || ap.APN == "*") {
				prof = ap
				break
			}
		}
		if prof == nil {
			p.c.Log.Info("Gx session for unsubscribed APN", "imsi", sub.IMSI, "apn", apn)
			return finish(a().Experimental(d.Vendor3GPP, d.ExpErrorInitialParameters))
		}
		now := time.Now().UTC()
		v6, _ := ueIPv6Key(req)
		sess := &model.PolicySession{ID: sid, IMSI: sub.IMSI, MSISDN: sub.MSISDN, MemberID: mem.ID, APN: prof.APN,
			UEIPv4: ueIPv4(req), UEIPv6Prefix: v6, PGWHost: req.OriginHostValue(), PGWRealm: req.OriginRealmValue(),
			RATType: req.U32(d.RATType), LastUpdate: &now}
		for _, k := range sess.DocKeys() {
			if _, old, err := p.c.Store.Owner(ctx, k.Kind, k.Value); err == nil && old != sid {
				if stale, err := store.Get[model.PolicySession](ctx, p.c.Store, old); err == nil {
					p.c.Log.Info("replacing stale Gx session for reused UE address", "old", old, "address", k.Value)
					p.dropSession(ctx, stale, true)
				}
			}
		}
		pc, pv := uint32(1), uint32(1)
		if prof.PreemptionCapability {
			pc = 0
		}
		if prof.PreemptionVulnerability {
			pv = 0
		}
		usageAVPs, allowed := p.usageInitial(ctx, sub, sess, prof)
		if !allowed {
			p.c.Log.Info("Gx session refused: fair usage allowance used up", "imsi", sub.IMSI, "apn", apn)
			p.c.Emit(ctx, model.Event{Type: "policy.session.start", IMSI: sub.IMSI, MemberID: mem.ID, Interface: "Gx",
				Node: req.OriginHostValue(), Result: "allowance used up", Data: map[string]any{"apn": prof.APN}})
			return finish(a().Result(d.ResultAuthorizationRejected))
		}
		m := finish(a().Result(d.ResultSuccess))
		m.Add(d.DefaultEPSBearerQoS.Group(d.QoSClassIdentifier.U32(prof.QCI),
			d.AllocationRetentionPrio.Group(d.PriorityLevel.U32(prof.ARPPriority), d.PreemptionCapability.U32(pc), d.PreemptionVulnerability.U32(pv))))
		if !sess.Throttled {
			m.Add(d.QoSInformation.Group(d.APNAggregateMaxBitrateUL.U32(clamp(prof.AMBRUL)), d.APNAggregateMaxBitrateDL.U32(clamp(prof.AMBRDL))))
		}
		m.Add(usageAVPs...)
		var defs []*d.AVP
		for _, rid := range prof.ChargingRules {
			r, err := store.Get[model.ChargingRule](ctx, p.c.Store, rid)
			if err != nil {
				continue
			}
			defs = append(defs, ruleDefinition(r.Name, r.QCI, r.ARPPriority, r.PreemptionCapability, r.PreemptionVulnerability,
				r.MBRUL, r.MBRDL, r.GBRUL, r.GBRDL, r.Precedence, r.RatingGroup, r.Flows, p.cfg.UplinkFlowMode))
			sess.Rules = append(sess.Rules, r.Name)
		}
		if len(defs) > 0 {
			m.Add(d.ChargingRuleInstall.Group(defs...))
		}
		if err := p.c.Store.Put(ctx, sess); err != nil {
			p.c.Log.Error("store Gx session", "err", err)
			return finish(a().Result(d.ResultUnableToComply))
		}
		p.c.Metrics.Series.Add("pcrf", 1)
		p.c.Emit(ctx, model.Event{Type: "policy.session.start", IMSI: sub.IMSI, MemberID: mem.ID, Interface: "Gx", Node: sess.PGWHost,
			Data: map[string]any{"apn": sess.APN, "ue_ipv4": sess.UEIPv4, "ue_ipv6": sess.UEIPv6Prefix, "throttled": sess.Throttled}})
		return m
	case 2: // UPDATE_REQUEST
		sess, err := store.Get[model.PolicySession](ctx, p.c.Store, sid)
		if err != nil {
			return finish(a().Result(d.ResultUnknownSessionID))
		}
		now := time.Now().UTC()
		sess.LastUpdate = &now
		if req.Has(d.RATType) {
			sess.RATType = req.U32(d.RATType)
		}
		for _, rep := range req.FindAll(d.ChargingRuleReport) {
			if rep.Child(d.PCCRuleStatus).Uint32() == 1 { // INACTIVE
				for _, n := range rep.ChildrenOf(d.ChargingRuleName) {
					p.c.Log.Warn("PCEF reports PCC rule inactive", "session", sid, "rule", n.String(), "cause", rep.Child(d.RuleFailureCode).Uint32())
					go p.notifyLossOfBearer(sess, n.String())
				}
			}
		}
		ans := finish(a().Result(d.ResultSuccess))
		ans.Add(p.usageUpdate(ctx, req, sess, false)...)
		_ = p.c.Store.Put(ctx, sess)
		return ans
	case 3: // TERMINATION_REQUEST
		if sess, err := store.Get[model.PolicySession](ctx, p.c.Store, sid); err == nil {
			p.usageUpdate(ctx, req, sess, true)
			p.dropSession(ctx, sess, true)
			if !sess.Emergency {
				p.c.Emit(ctx, model.Event{Type: "policy.session.stop", IMSI: sess.IMSI, MemberID: sess.MemberID, Interface: "Gx",
					Node: sess.PGWHost, Data: map[string]any{"apn": sess.APN}})
			}
		}
		return finish(a().Result(d.ResultSuccess))
	}
	return finish(a().Result(d.ResultSuccess))
}

// emergency accepts an emergency PDN connection for any UE, known or not,
// with QCI 5 and ARP priority 1 that may pre-empt other bearers.
func (p *PCRF) emergency(ctx context.Context, req, m *d.Message, sid, apn string) *d.Message {
	imsi, msisdn := subscriptionIDs(req)
	sess := &model.PolicySession{ID: sid, IMSI: imsi, MSISDN: msisdn, APN: apn, Emergency: true, UEIPv4: ueIPv4(req),
		PGWHost: req.OriginHostValue(), PGWRealm: req.OriginRealmValue(), RATType: req.U32(d.RATType)}
	sess.UEIPv6Prefix, _ = ueIPv6Key(req)
	if uei := req.Find(d.UserEquipmentInfo); uei != nil && uei.Child(d.UserEquipmentInfoType).Uint32() == 0 {
		// IMEISV as decimal digits (RFC 4006), or TBCD from some PCEFs.
		v := uei.Child(d.UserEquipmentInfoValue).Bytes()
		if strings.Trim(string(v), "0123456789") == "" {
			sess.IMEI = string(v)
		} else {
			sess.IMEI = core.DecodeTBCD(v)
		}
	}
	if sub, mem, err := p.lookupSubscriber(ctx, imsi, msisdn); err == nil {
		sess.IMSI, sess.MSISDN, sess.MemberID = sub.IMSI, sub.MSISDN, mem.ID
	}
	now := time.Now().UTC()
	sess.LastUpdate = &now
	for _, k := range sess.DocKeys() {
		if _, old, err := p.c.Store.Owner(ctx, k.Kind, k.Value); err == nil && old != sid {
			if stale, err := store.Get[model.PolicySession](ctx, p.c.Store, old); err == nil {
				p.dropSession(ctx, stale, true)
			}
		}
	}
	if err := p.c.Store.Put(ctx, sess); err != nil {
		return m.Result(d.ResultUnableToComply)
	}
	p.c.Log.Info("emergency PDN connection", "imsi", sess.IMSI, "imei", sess.IMEI, "pgw", sess.PGWHost)
	return m.Result(d.ResultSuccess).Add(
		d.DefaultEPSBearerQoS.Group(d.QoSClassIdentifier.U32(5),
			d.AllocationRetentionPrio.Group(d.PriorityLevel.U32(1), d.PreemptionCapability.U32(0), d.PreemptionVulnerability.U32(1))),
		d.QoSInformation.Group(d.APNAggregateMaxBitrateUL.U32(2_000_000), d.APNAggregateMaxBitrateDL.U32(2_000_000)))
}

// sendGx sends RAR to the PCEF holding the Gx session.
func (p *PCRF) sendGx(ctx context.Context, sess *model.PolicySession, avps ...*d.AVP) error {
	host, realm := p.c.Node.Identity()
	m := d.NewRequest(d.CmdReAuth, d.AppGx)
	m.Add(d.SessionID.Str(sess.ID), d.AuthApplicationID.U32(d.AppGx), d.OriginHost.Str(host), d.OriginRealm.Str(realm),
		d.DestinationRealm.Str(sess.PGWRealm), d.DestinationHost.Str(sess.PGWHost), d.ReAuthRequestType.U32(0))
	m.Add(avps...)
	rctx, cancel := context.WithTimeout(ctx, p.cfg.RARTimeout.Duration)
	defer cancel()
	ans, err := p.c.Send(rctx, "Gx-RAR", m)
	if err != nil {
		return err
	}
	if !ans.Succeeded() {
		code, _, _ := ans.ResultCodes()
		return fmt.Errorf("PCEF rejected RAR with %d", code)
	}
	return nil
}

// --- Rx -------------------------------------------------------------------------------

func shortID(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:4])
}

var errNoSession = errors.New("no IP-CAN session for the UE address")

func (p *PCRF) bind(ctx context.Context, req *d.Message) (*model.PolicySession, error) {
	if v4 := ueIPv4(req); v4 != "" {
		if _, id, err := p.c.Store.Owner(ctx, "ue_ipv4", v4); err == nil {
			return store.Get[model.PolicySession](ctx, p.c.Store, id)
		}
	}
	if key, ip := ueIPv6Key(req); key != "" {
		if len(p.allowV6) > 0 && !slices.ContainsFunc(p.allowV6, func(n *net.IPNet) bool { return n.Contains(ip) }) {
			return nil, fmt.Errorf("UE address %s is outside the IMS IPv6 prefixes", ip)
		}
		if _, id, err := p.c.Store.Owner(ctx, "ue_ipv6", key); err == nil {
			return store.Get[model.PolicySession](ctx, p.c.Store, id)
		}
	}
	return nil, errNoSession
}

func mediaName(t uint32) string {
	switch t {
	case 0:
		return "audio"
	case 1:
		return "video"
	case 2:
		return "data"
	case 3:
		return "application"
	case 5:
		return "text"
	case 6:
		return "message"
	}
	return "other"
}

func (p *PCRF) aar(ctx context.Context, peer *d.Peer, req *d.Message) *d.Message {
	sid := req.SessionIDValue()
	gx, err := p.bind(ctx, req)
	if err != nil {
		p.c.Log.Info("Rx binding failed", "session", sid, "err", err)
		return answer(req, d.AppRx).Experimental(d.Vendor3GPP, d.ExpIPCANSessionNotAvailable)
	}
	if !gx.Emergency && !core.PeerAllowsMember(peer, gx.MemberID) {
		return answer(req, d.AppRx).Experimental(d.Vendor3GPP, d.ExpIPCANSessionNotAvailable)
	}
	rx, err := store.Get[model.RxSession](ctx, p.c.Store, sid)
	if err != nil {
		rx = &model.RxSession{ID: sid, GxSessionID: gx.ID, IMSI: gx.IMSI, MemberID: gx.MemberID, AFHost: req.OriginHostValue(), AFRealm: req.OriginRealmValue()}
	}
	mcds := req.FindAll(d.MediaComponentDescription)
	if len(mcds) == 0 {
		rx.Signalling = true
	}
	var installs []*d.AVP
	var names, media []string
	afCharging := req.Find(d.AFChargingIdentifier)
	for _, mcd := range mcds {
		num := mcd.Child(d.MediaComponentNumber).Uint32()
		status := uint32(2)
		if fs := mcd.Child(d.FlowStatus); fs != nil {
			status = fs.Uint32()
		}
		if status == 3 || status == 4 { // DISABLED or REMOVED
			continue
		}
		mt := mcd.Child(d.MediaType).Uint32()
		qci := p.cfg.OtherQCI
		switch mt {
		case 0:
			qci = p.cfg.AudioQCI
		case 1:
			qci = p.cfg.VideoQCI
		}
		mbrUL, mbrDL := uint64(mcd.Child(d.MaxRequestedBandwidthUL).Uint32()), uint64(mcd.Child(d.MaxRequestedBandwidthDL).Uint32())
		var gbrUL, gbrDL uint64
		if qci >= 1 && qci <= 4 {
			gbrUL, gbrDL = mbrUL, mbrDL
		}
		var flows []model.RuleFlow
		for _, sub := range mcd.ChildrenOf(d.MediaSubComponent) {
			for _, fd := range sub.ChildrenOf(d.FlowDescription) {
				desc, dir := NormalizeFlow(fd.String(), p.cfg.UplinkFlowMode)
				fl := model.RuleFlow{Description: desc}
				switch dir {
				case 1:
					fl.Direction = "downlink"
				case 2:
					fl.Direction = "uplink"
				}
				flows = append(flows, fl)
			}
		}
		name := fmt.Sprintf("rx-%s-%d", shortID(sid), num)
		var extra []*d.AVP
		if afCharging != nil {
			extra = append(extra, d.AFChargingIdentifier.Raw(afCharging.Bytes()))
		}
		installs = append(installs, ruleDefinition(name, qci, p.cfg.MediaARP, true, false, mbrUL, mbrDL, gbrUL, gbrDL, 100+num, 0, flows, p.cfg.UplinkFlowMode, extra...))
		names = append(names, name)
		media = append(media, fmt.Sprintf("%s #%d QCI %d %d/%d kbps", mediaName(mt), num, qci, mbrUL/1000, mbrDL/1000))
	}
	var removes []string
	for _, old := range rx.Rules {
		if !slices.Contains(names, old) {
			removes = append(removes, old)
		}
	}
	if len(installs) > 0 || len(removes) > 0 {
		var avps []*d.AVP
		if len(removes) > 0 {
			var rm []*d.AVP
			for _, n := range removes {
				rm = append(rm, d.ChargingRuleName.Str(n))
			}
			avps = append(avps, d.ChargingRuleRemove.Group(rm...))
		}
		if len(installs) > 0 {
			avps = append(avps, d.ChargingRuleInstall.Group(installs...))
		}
		if err := p.sendGx(ctx, gx, avps...); err != nil {
			p.c.Log.Warn("dedicated bearer setup failed", "imsi", gx.IMSI, "err", err)
			return answer(req, d.AppRx).Result(d.ResultUnableToComply)
		}
	}
	if len(mcds) > 0 {
		rx.Rules, rx.Media = names, media
	}
	if err := p.c.Store.Put(ctx, rx); err != nil {
		return answer(req, d.AppRx).Result(d.ResultUnableToComply)
	}
	if !slices.Contains(gx.RxSessions, sid) {
		gx.RxSessions = append(gx.RxSessions, sid)
	}
	gx.Rules = slices.DeleteFunc(gx.Rules, func(n string) bool { return slices.Contains(removes, n) })
	for _, n := range names {
		if !slices.Contains(gx.Rules, n) {
			gx.Rules = append(gx.Rules, n)
		}
	}
	_ = p.c.Store.Put(ctx, gx)
	if len(names) > 0 {
		p.c.Metrics.Series.Add("bearers", int64(len(names)))
	}
	return answer(req, d.AppRx).Result(d.ResultSuccess)
}

func (p *PCRF) str(ctx context.Context, peer *d.Peer, req *d.Message) *d.Message {
	sid := req.SessionIDValue()
	rx, err := store.Get[model.RxSession](ctx, p.c.Store, sid)
	if err != nil {
		return answer(req, d.AppRx).Result(d.ResultUnknownSessionID)
	}
	if gx, err := store.Get[model.PolicySession](ctx, p.c.Store, rx.GxSessionID); err == nil {
		if len(rx.Rules) > 0 {
			var rm []*d.AVP
			for _, n := range rx.Rules {
				rm = append(rm, d.ChargingRuleName.Str(n))
			}
			if err := p.sendGx(ctx, gx, d.ChargingRuleRemove.Group(rm...)); err != nil {
				p.c.Log.Warn("dedicated bearer release failed", "imsi", gx.IMSI, "err", err)
			}
		}
		gx.RxSessions = slices.DeleteFunc(gx.RxSessions, func(s string) bool { return s == sid })
		gx.Rules = slices.DeleteFunc(gx.Rules, func(n string) bool { return slices.Contains(rx.Rules, n) })
		_ = p.c.Store.Put(ctx, gx)
	}
	_ = p.c.Store.Delete(ctx, rx)
	return answer(req, d.AppRx).Result(d.ResultSuccess)
}

// abortAF tells the P-CSCF that the bearer has gone (ASR, Abort-Cause BEARER_RELEASED).
func (p *PCRF) abortAF(rx *model.RxSession) {
	host, realm := p.c.Node.Identity()
	m := d.NewRequest(d.CmdAbortSession, d.AppRx)
	m.Add(d.SessionID.Str(rx.ID), d.OriginHost.Str(host), d.OriginRealm.Str(realm), d.DestinationRealm.Str(rx.AFRealm),
		d.DestinationHost.Str(rx.AFHost), d.AuthApplicationID.U32(d.AppRx), d.AbortCause.U32(0))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := p.c.Send(ctx, "Rx-ASR", m); err != nil {
		p.c.Log.Debug("Abort-Session to AF failed", "af", rx.AFHost, "err", err)
	}
}

// notifyLossOfBearer reports a failed dedicated bearer to the owning AF session
// (RAR with Specific-Action INDICATION_OF_LOSS_OF_BEARER).
func (p *PCRF) notifyLossOfBearer(sess *model.PolicySession, rule string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, rid := range sess.RxSessions {
		rx, err := store.Get[model.RxSession](ctx, p.c.Store, rid)
		if err != nil || !slices.Contains(rx.Rules, rule) {
			continue
		}
		host, realm := p.c.Node.Identity()
		m := d.NewRequest(d.CmdReAuth, d.AppRx)
		m.Add(d.SessionID.Str(rx.ID), d.OriginHost.Str(host), d.OriginRealm.Str(realm), d.DestinationRealm.Str(rx.AFRealm),
			d.DestinationHost.Str(rx.AFHost), d.AuthApplicationID.U32(d.AppRx), d.SpecificAction.U32(2))
		if _, err := p.c.Send(ctx, "Rx-RAR", m); err != nil {
			p.c.Log.Debug("loss-of-bearer notification failed", "af", rx.AFHost, "err", err)
		}
	}
}
