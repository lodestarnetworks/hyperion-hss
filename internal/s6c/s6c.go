// Package s6c implements the HSS side of S6c (TS 29.338) for SMS in MME and
// SMS over Diameter, and the SLh interface (TS 29.173) for location services.
package s6c

import (
	"context"
	"slices"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/core"
	d "lodestarnetworks.co.uk/hyperion/internal/diameter"
	"lodestarnetworks.co.uk/hyperion/internal/model"
)

// S6c serves SMS-GMSC/SMS router queries and GMLC routing queries.
type S6c struct{ c *core.Core }

// Register installs S6c and SLh handlers.
func Register(c *core.Core) *S6c {
	h := &S6c{c: c}
	s6c := d.AppSpec{ID: d.AppS6c, Vendor: d.Vendor3GPP}
	c.Node.Handle(s6c, d.CmdSendRoutingInfoForSM, h.srr)
	c.Node.Handle(s6c, d.CmdReportSMDeliveryStatus, h.rdr)
	c.Node.Handle(d.AppSpec{ID: d.AppSLh, Vendor: d.Vendor3GPP}, d.CmdLCSRoutingInfo, h.rir)
	c.S6c = h
	return h
}

func (h *S6c) answer(req *d.Message) *d.Message {
	a := req.Answer()
	a.Add(d.VendorSpecificApplicationID.Group(d.VendorID.U32(d.Vendor3GPP), d.AuthApplicationID.U32(req.AppID)))
	return a.Add(d.AuthSessionState.U32(1))
}

func (h *S6c) exp(req *d.Message, code uint32) *d.Message {
	return h.answer(req).Experimental(d.Vendor3GPP, code)
}

func (h *S6c) lookup(ctx context.Context, p *d.Peer, imsi, msisdnTBCD string) (*model.Subscriber, *model.Member, uint32) {
	var sub *model.Subscriber
	var err error
	switch {
	case imsi != "":
		sub, err = h.c.Store.Subscriber(ctx, imsi)
	case msisdnTBCD != "":
		sub, err = h.c.Store.SubscriberByMSISDN(ctx, msisdnTBCD)
	default:
		return nil, nil, d.ExpErrorUserUnknown
	}
	if err != nil {
		return nil, nil, d.ExpErrorUserUnknown
	}
	sub, mem, err := h.c.Load(ctx, sub.IMSI)
	if err != nil || !core.PeerAllowsMember(p, mem.ID) {
		return nil, nil, d.ExpErrorUserUnknown
	}
	return sub, mem, 0
}

// MWD-Status bits (TS 29.338 §5.3.3.8).
const (
	mwdSCAddressNotIncluded = 1 << 0
	mwdMNRFSet              = 1 << 1
	mwdMNRGSet              = 1 << 3
)

func (h *S6c) srr(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
	sub, mem, code := h.lookup(ctx, p, req.UserNameValue(), core.DecodeTBCD(req.Find(d.MSISDN).Bytes()))
	if code != 0 {
		return h.exp(req, code)
	}
	if !mem.Services.SMS || !sub.SMS.Enabled {
		return h.exp(req, d.ExpErrorServiceNotSubscribed)
	}
	if sub.SMS.MTBarred {
		return h.exp(req, d.ExpErrorServiceBarred)
	}
	st, _ := h.c.Store.EPSState(ctx, sub.IMSI)
	a := h.answer(req)
	var nodes []*d.AVP
	if st != nil && st.MMEHost != "" && !st.PurgedMME && st.SMSInMME {
		nodes = append(nodes, d.ServingNode.Group(d.MMEName.Str(st.MMEHost), d.MMERealm.Str(st.MMERealm),
			d.MMENumberForMTSMS.RawIf(core.EncodeTBCD(st.MMENumberForMTSMS))))
	}
	if st != nil && st.SGSNHost != "" && !st.PurgedSGSN {
		sgsn := []*d.AVP{d.SGSNName.Str(st.SGSNHost), d.SGSNRealm.Str(st.SGSNRealm)}
		if st.SGSNNumber != "" {
			sgsn = append(sgsn, d.SGSNNumber.Raw(core.EncodeTBCD(st.SGSNNumber)))
		}
		if len(nodes) == 0 {
			nodes = append(nodes, d.ServingNode.Group(sgsn...))
		} else {
			nodes = append(nodes, d.AdditionalServingNode.Group(sgsn...))
		}
	}
	if len(nodes) == 0 {
		sc := req.Find(d.SCAddress).Bytes()
		h.c.UpdateEPSState(ctx, sub, func(s *model.EPSState) {
			s.MNRF = true
			if len(sc) > 0 {
				addr := core.DecodeTBCD(sc)
				if !slices.ContainsFunc(s.MWD, func(m model.MWDEntry) bool { return m.SCAddress == addr }) && len(s.MWD) < 32 {
					s.MWD = append(s.MWD, model.MWDEntry{SCAddress: addr, Host: req.OriginHostValue(), Realm: req.OriginRealmValue()})
				}
			}
		})
		return a.Experimental(d.Vendor3GPP, d.ExpErrorAbsentUser).Add(d.UserName.Str(sub.IMSI), d.MWDStatus.U32(mwdMNRFSet))
	}
	a.Result(d.ResultSuccess).Add(d.UserName.Str(sub.IMSI))
	a.Add(nodes...)
	if st != nil && len(st.MWD) > 0 {
		a.Add(d.MWDStatus.U32(mwdMNRFSet))
	}
	h.c.Metrics.Series.Add("sms", 1)
	return a
}

func (h *S6c) rdr(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
	ui := req.Find(d.UserIdentifier)
	sub, _, code := h.lookup(ctx, p, ui.Child(d.UserName).String(), core.DecodeTBCD(ui.Child(d.MSISDN).Bytes()))
	if code != 0 {
		return h.exp(req, code)
	}
	sc := core.DecodeTBCD(req.Find(d.SCAddress).Bytes())
	outcome := req.Find(d.SMDeliveryOutcome)
	absent, delivered := false, false
	for _, o := range outcome.Children() {
		switch o.Child(d.SMDeliveryCause).Uint32() {
		case 1:
			absent = true
		case 2:
			delivered = true
		}
	}
	h.c.UpdateEPSState(ctx, sub, func(s *model.EPSState) {
		switch {
		case delivered:
			s.MWD = slices.DeleteFunc(s.MWD, func(m model.MWDEntry) bool { return m.SCAddress == sc })
			s.MNRF = len(s.MWD) > 0 && s.MNRF
		case absent && sc != "":
			s.MNRF = true
			if !slices.ContainsFunc(s.MWD, func(m model.MWDEntry) bool { return m.SCAddress == sc }) && len(s.MWD) < 32 {
				s.MWD = append(s.MWD, model.MWDEntry{SCAddress: sc, Host: req.OriginHostValue(), Realm: req.OriginRealmValue()})
			}
		}
	})
	a := h.answer(req).Result(d.ResultSuccess)
	if sub.MSISDN != "" {
		a.Add(d.UserIdentifier.Group(d.MSISDN.Raw(core.EncodeTBCD(sub.MSISDN))))
	}
	return a
}

// AlertServiceCentres sends Alert-Service-Centre to every SMS-GMSC holding
// message waiting data once the UE becomes reachable (TS 29.338 §5.3.2.3).
func (h *S6c) AlertServiceCentres(ctx context.Context, imsi string) int {
	sub, err := h.c.Store.Subscriber(ctx, imsi)
	if err != nil {
		return 0
	}
	st, _ := h.c.Store.EPSState(ctx, imsi)
	if st == nil || len(st.MWD) == 0 {
		return 0
	}
	sent := 0
	var remaining []model.MWDEntry
	for _, m := range st.MWD {
		if strings.HasPrefix(m.Host, "gsup:") {
			if h.c.GSUP == nil || h.c.GSUP.AlertServiceCentre(ctx, imsi, m.Host) != nil {
				remaining = append(remaining, m)
			} else {
				sent++
			}
			continue
		}
		realm := m.Realm
		if realm == "" {
			remaining = append(remaining, m)
			continue
		}
		req := h.c.NewRequest(d.AppS6c, d.CmdAlertServiceCentre, m.Host, realm)
		ui := []*d.AVP{d.UserName.Str(imsi)}
		if sub.MSISDN != "" {
			ui = append(ui, d.MSISDN.Raw(core.EncodeTBCD(sub.MSISDN)))
		}
		req.Add(d.SCAddress.Raw(core.EncodeTBCD(m.SCAddress)), d.UserIdentifier.Group(ui...))
		sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		ans, err := h.c.Send(sctx, "ALR", req)
		cancel()
		if err != nil || !ans.Succeeded() {
			remaining = append(remaining, m)
			continue
		}
		sent++
	}
	h.c.UpdateEPSState(ctx, sub, func(s *model.EPSState) {
		s.MWD = remaining
		s.MNRF = len(remaining) > 0
	})
	return sent
}

// --- SLh RIR/RIA (TS 29.173 §6.2.1) ------------------------------------------------

func (h *S6c) rir(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
	sub, mem, code := h.lookup(ctx, p, req.UserNameValue(), core.DecodeTBCD(req.Find(d.MSISDN).Bytes()))
	if code != 0 {
		return h.exp(req, code)
	}
	if !mem.Services.LCS {
		return h.exp(req, d.ExpErrorUnauthorizedRequestingNetwork)
	}
	st, _ := h.c.Store.EPSState(ctx, sub.IMSI)
	if st == nil || (st.MMEHost == "" || st.PurgedMME) && (st.SGSNHost == "" || st.PurgedSGSN) {
		return h.exp(req, d.ExpErrorAbsentUserLCS)
	}
	a := h.answer(req).Result(d.ResultSuccess).Add(d.UserName.Str(sub.IMSI))
	if sub.MSISDN != "" {
		a.Add(d.MSISDN.Raw(core.EncodeTBCD(sub.MSISDN)))
	}
	if st.MMEHost != "" && !st.PurgedMME {
		a.Add(d.ServingNode.Group(d.MMEName.Str(st.MMEHost), d.MMERealm.Str(st.MMERealm)))
		if st.SGSNHost != "" && !st.PurgedSGSN {
			a.Add(d.AdditionalServingNode.Group(d.SGSNName.Str(st.SGSNHost), d.SGSNRealm.Str(st.SGSNRealm)))
		}
	} else {
		a.Add(d.ServingNode.Group(d.SGSNName.Str(st.SGSNHost), d.SGSNRealm.Str(st.SGSNRealm)))
	}
	return a
}
