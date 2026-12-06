package hss

import (
	"context"
	"encoding/hex"
	"fmt"

	"lodestarnetworks.co.uk/hyperion/internal/model"
	"lodestarnetworks.co.uk/hyperion/internal/store"
)

func intp(v int) *int { return &v }

// SeedDemo loads a small three-member federation for evaluation. It does
// nothing when any member already exists. PLMNs use the test MCC 999 and
// numbers come from Ofcom's drama range (07700 900xxx).
func (s *Server) SeedDemo(ctx context.Context) error {
	st := s.Core.Store
	if _, n, err := store.List[model.Member](ctx, st, store.Filter{Limit: 1}); err != nil || n > 0 {
		return err
	}
	all := model.Services{EPS: true, Legacy: true, IMS: true, SMS: true, NonEPC: true, Roaming: true, LCS: true, GBA: true, FiveG: true}
	members := []*model.Member{
		{ID: "lodestar", Name: "Lodestar Networks", Status: "active", PLMNs: []model.PLMN{{MCC: "999", MNC: "70"}}, Services: all,
			NumberRanges:   []model.NumberRange{{Start: "447700900000", End: "447700900499", Service: "mobile", Label: "Drama range (demo)"}},
			MaxSubscribers: 50000, Contact: "noc@lodestar.example",
			IMS: model.IMSSettings{SCSCFNames: []string{"sip:scscf.ims.mnc070.mcc999.3gppnetwork.org:6060"}, PrimaryCCF: "aaa://ccf.ims.mnc070.mcc999.3gppnetwork.org"}},
		{ID: "valley-mobile", Name: "Valley Community Mobile", Status: "active", PLMNs: []model.PLMN{{MCC: "999", MNC: "71"}},
			Services:     model.Services{EPS: true, IMS: true, SMS: true, Roaming: true},
			NumberRanges: []model.NumberRange{{Start: "447700900500", End: "447700900799", Service: "mobile", Label: "Sub-allocated block"}},
			IMS:          model.IMSSettings{SCSCFNames: []string{"sip:scscf.ims.mnc071.mcc999.3gppnetwork.org:6060"}}},
		{ID: "harbour-net", Name: "Harbour Fibre & Wireless", Status: "onboarding", PLMNs: []model.PLMN{{MCC: "999", MNC: "72"}},
			Services:     model.Services{EPS: true, SMS: true, Roaming: true},
			NumberRanges: []model.NumberRange{{Start: "447700900800", End: "447700900999", Service: "mobile", Label: "Pilot block"}}},
	}
	for _, m := range members {
		m.Realm, m.IMSDomain = m.PLMNs[0].EPCRealm(), m.PLMNs[0].IMSDomain()
		if err := st.Put(ctx, m); err != nil {
			return err
		}
	}
	s.Core.Policy.Invalidate()
	apns := []*model.APNProfile{
		{ID: "lodestar-internet", MemberID: "lodestar", APN: "internet", ContextID: 1, PDNType: "ipv4v6", QCI: 9, ARPPriority: 8, PreemptionVulnerability: true,
			AMBRUL: 100_000_000, AMBRDL: 300_000_000, ChargingCharacteristics: "0800", Description: "Default internet with local breakout when roaming"},
		{ID: "lodestar-ims", MemberID: "lodestar", APN: "ims", ContextID: 2, PDNType: "ipv4v6", QCI: 5, ARPPriority: 1, PreemptionCapability: true,
			AMBRUL: 2_000_000, AMBRDL: 2_000_000, Description: "IMS signalling bearer for VoLTE"},
		{ID: "valley-internet", MemberID: "valley-mobile", APN: "internet", ContextID: 1, PDNType: "ipv4v6", QCI: 9, ARPPriority: 8, AMBRUL: 50_000_000, AMBRDL: 150_000_000},
		{ID: "valley-ims", MemberID: "valley-mobile", APN: "ims", ContextID: 2, PDNType: "ipv4v6", QCI: 5, ARPPriority: 1, AMBRUL: 2_000_000, AMBRDL: 2_000_000},
		{ID: "harbour-internet", MemberID: "harbour-net", APN: "internet", ContextID: 1, PDNType: "ipv4", QCI: 9, ARPPriority: 9, AMBRUL: 30_000_000, AMBRDL: 80_000_000},
	}
	for _, a := range apns {
		if err := st.Put(ctx, a); err != nil {
			return err
		}
	}
	for _, id := range []string{"lodestar", "valley-mobile"} {
		m, _ := s.Core.Policy.Member(ctx, id)
		p := &model.IMSServiceProfile{ID: id + "-mmtel", MemberID: id, Name: "MMTel voice", SubscribedMediaProfileID: intp(0),
			IFCs: []model.IFC{{Name: "MMTel originating and terminating", Priority: 0, ServerName: "sip:mmtel." + m.IMSDomain,
				SPTs: []model.SPT{{Group: 0, Method: "INVITE"}, {Group: 1, Method: "MESSAGE"}}},
				{Name: "Third-party registration", Priority: 1, ServerName: "sip:mmtel." + m.IMSDomain, IncludeRegisterRequest: true,
					SPTs: []model.SPT{{Group: 0, Method: "REGISTER"}}, ProfilePartIndicator: intp(0)}}}
		if err := st.Put(ctx, p); err != nil {
			return err
		}
	}
	agreements := []*model.RoamingAgreement{
		{ID: "lodestar-valley-mobile", HomeMember: "lodestar", VisitedMember: "valley-mobile", Status: "active",
			Services: model.RoamingServices{Data: true, Voice: true, SMS: true}, LocalBreakout: true, Notes: "Validated in the controlled data pilot"},
		{ID: "valley-mobile-lodestar", HomeMember: "valley-mobile", VisitedMember: "lodestar", Status: "active",
			Services: model.RoamingServices{Data: true, SMS: true}, LocalBreakout: true},
		{ID: "lodestar-harbour-net", HomeMember: "lodestar", VisitedMember: "harbour-net", Status: "testing",
			Services: model.RoamingServices{Data: true}, LocalBreakout: true, Notes: "Test subscribers only until validation completes"},
	}
	for _, a := range agreements {
		if err := st.Put(ctx, a); err != nil {
			return err
		}
	}
	s.Core.Policy.Invalidate()
	// 3GPP TS 35.207 test set 1 key material: public test values only.
	k, _ := hex.DecodeString("465b5ce8b199b49faa5f0a2ee238a6bc")
	opc, _ := hex.DecodeString("cd63cb71954a9f4e48a5994e37a02baf")
	type demoSub struct {
		imsi, member, msisdn, label string
		apns                        []string
		ims, test                   bool
	}
	subs := []demoSub{
		{"999700000000001", "lodestar", "447700900001", "VoLTE demo handset", []string{"lodestar-internet", "lodestar-ims"}, true, false},
		{"999700000000002", "lodestar", "447700900002", "Demo router", []string{"lodestar-internet"}, false, false},
		{"999700000000003", "lodestar", "447700900003", "Field test SIM", []string{"lodestar-internet", "lodestar-ims"}, true, true},
		{"999710000000001", "valley-mobile", "447700900501", "Village hall hotspot", []string{"valley-internet"}, false, false},
		{"999710000000002", "valley-mobile", "447700900502", "Volunteer handset", []string{"valley-internet", "valley-ims"}, true, false},
		{"999720000000001", "harbour-net", "447700900801", "Harbour pilot SIM", []string{"harbour-internet"}, false, true},
	}
	for _, d := range subs {
		m, _ := s.Core.Policy.Member(ctx, d.member)
		sub := &model.Subscriber{IMSI: d.imsi, MemberID: d.member, MSISDN: d.msisdn, Status: "active", Test: d.test, Label: d.label,
			Auth: model.AuthProfile{Algorithm: "milenage", AMF: "8000", OPType: "opc", KeySet: true},
			EPS: model.EPSProfile{Enabled: true, NetworkAccessMode: "packet_only", AMBRUL: 100_000_000, AMBRDL: 300_000_000,
				APNs: d.apns, DefaultAPN: d.apns[0], Interworking5GS: m.Services.FiveG},
			SMS: model.SMSProfile{Enabled: m.Services.SMS}, NonEPC: m.Services.NonEPC, Roaming: model.RoamingProfile{Allowed: true}}
		if d.ims {
			dom := m.IMSDomain
			sub.IMS = model.IMSProfile{Enabled: true, IMPI: d.imsi + "@" + dom, ServiceProfileID: d.member + "-mmtel",
				AuthSchemes: []string{"Digest-AKAv1-MD5", "Digest-AKAv2-SHA-256"},
				IMPUs: []model.IMPU{{URI: "sip:" + d.imsi + "@" + dom, ImplicitSet: 1, Barred: true},
					{URI: "sip:+" + d.msisdn + "@" + dom, ImplicitSet: 1}, {URI: "tel:+" + d.msisdn, ImplicitSet: 1}}}
		}
		if err := s.Core.Policy.ValidateSubscriber(ctx, sub, m); err != nil {
			return fmt.Errorf("demo subscriber %s: %w", d.imsi, err)
		}
		if err := st.Put(ctx, sub); err != nil {
			return err
		}
		if err := st.PutSecrets(ctx, d.member, &model.Secrets{IMSI: d.imsi, K: k, OP: opc}); err != nil {
			return err
		}
	}
	if err := st.Put(ctx, &model.Equipment{IMEI: "00101005", Status: "blacklisted", Reason: "Reported stolen batch (demo)"}); err != nil {
		return err
	}
	for _, r := range []*model.USSDRoute{
		{ID: "own-number", Prefix: "*#100#", Action: model.USSDInternal, Handler: "own-msisdn", Enabled: true, Description: "Tells callers their own number"},
		{ID: "own-info", Prefix: "*#101#", Action: model.USSDInternal, Handler: "own-info", Enabled: true, Description: "Number, IMSI and network"},
	} {
		if err := st.Put(ctx, r); err != nil {
			return err
		}
	}
	if err := st.Put(ctx, &model.UsagePolicy{ID: "lodestar-fair-use", MemberID: "lodestar", Name: "50 GB a month, then 1 Mbps", Period: model.PeriodMonthly,
		ResetDay: 1, QuotaBytes: 50_000_000_000, ThrottleDL: 1_000_000, ThrottleUL: 512_000, APNs: []string{"internet"}, Enabled: true}); err != nil {
		return err
	}
	if router, err := st.Subscriber(ctx, "999700000000002"); err == nil {
		router.UsagePolicy = "lodestar-fair-use"
		if err := st.Put(ctx, router); err != nil {
			return err
		}
	}
	s.Core.Audit(ctx, "system", "", "seed", "demo", "", "loaded demo federation")
	s.Log.Info("loaded demo federation", "members", len(members), "subscribers", len(subs))
	return nil
}
