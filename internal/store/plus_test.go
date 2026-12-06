package store

import (
	"context"
	"testing"

	"lodestarnetworks.co.uk/hyperion/internal/model"
)

// A subscriber imported from VectorCore with the template's spelling
// (sip:4477..@d, tel:4477..): found by either spelling, then rewritten
// with the '+' by PlusIdentities, history kept.
func TestPlusIdentities(t *testing.T) {
	ctx := context.Background()
	s := open(t, "a")
	if err := s.Put(ctx, &model.Member{ID: "lodestar", PLMNs: []model.PLMN{{MCC: "999", MNC: "70"}}}); err != nil {
		t.Fatal(err)
	}
	const dom = "ims.mnc070.mcc999.3gppnetwork.org"
	sub := &model.Subscriber{IMSI: "999700000000001", MemberID: "lodestar", MSISDN: "447700900001", Status: "active",
		IMS: model.IMSProfile{Enabled: true, IMPI: "999700000000001@" + dom, IMPUs: []model.IMPU{
			{URI: "sip:999700000000001@" + dom, Barred: true, ImplicitSet: 1},
			{URI: "sip:447700900001@" + dom, ImplicitSet: 1}, {URI: "tel:447700900001", ImplicitSet: 1}}}}
	other := &model.Subscriber{IMSI: "999700000000002", MemberID: "lodestar", MSISDN: "447700900002", Status: "active",
		IMS: model.IMSProfile{Enabled: true, IMPI: "999700000000002@" + dom, IMPUs: []model.IMPU{
			{URI: "sip:+447700900002@" + dom, ImplicitSet: 1}, {URI: "tel:+447700900002", ImplicitSet: 1}}}}
	for _, x := range []*model.Subscriber{sub, other} {
		if err := s.Put(ctx, x); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Put(ctx, &model.IMSState{IMSI: sub.IMSI, MemberID: "lodestar", SCSCFName: "sip:scscf",
		Registrations: map[string]string{"sip:447700900001@" + dom: "registered", "sip:999700000000001@" + dom: "registered"}}); err != nil {
		t.Fatal(err)
	}
	// Either spelling finds the subscriber, before and after.
	check := func(when string) {
		for _, impu := range []string{"sip:447700900001@" + dom, "sip:+447700900001@" + dom, "tel:447700900001", "tel:+447700900001"} {
			if x, err := s.SubscriberByIMPU(ctx, impu); err != nil || x.IMSI != sub.IMSI {
				t.Fatalf("%s: %s not found: %v", when, impu, err)
			}
		}
	}
	check("before")
	rep, err := s.PlusIdentities(ctx, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if c := rep.Members["lodestar"]; c == nil || c.Subscribers != 1 || c.Identities != 2 || c.States != 1 || rep.Applied {
		t.Fatalf("dry run: %+v", rep.Members["lodestar"])
	}
	if x, _ := s.Subscriber(ctx, sub.IMSI); x.IMS.IMPUs[1].URI != "sip:447700900001@"+dom {
		t.Fatal("the dry run wrote")
	}
	if rep, err = s.PlusIdentities(ctx, "", true); err != nil || rep.Members["lodestar"].Failed != 0 {
		t.Fatalf("apply: %+v %v", rep, err)
	}
	x, _ := s.Subscriber(ctx, sub.IMSI)
	want := []string{"sip:999700000000001@" + dom, "sip:+447700900001@" + dom, "tel:+447700900001"}
	for i, u := range x.IMS.IMPUs {
		if u.URI != want[i] {
			t.Fatalf("identity %d: %s, want %s", i, u.URI, want[i])
		}
	}
	if !x.IMS.IMPUs[0].Barred {
		t.Fatal("barring lost")
	}
	st, _ := s.IMSState(ctx, sub.IMSI)
	if st.Registrations["sip:+447700900001@"+dom] != "registered" || st.Registrations["sip:999700000000001@"+dom] != "registered" || len(st.Registrations) != 2 {
		t.Fatalf("serving state: %v", st.Registrations)
	}
	check("after")
	// Nothing left to do; the change is in the history.
	if rep, _ := s.PlusIdentities(ctx, "", false); len(rep.Members) != 0 {
		t.Fatalf("second run: %+v", rep.Members)
	}
	h, err := s.History(ctx, HistoryFilter{Kind: model.KindSubscriber, ID: sub.IMSI})
	if err != nil || len(h) < 2 {
		t.Fatalf("history: %d entries, %v", len(h), err)
	}
	named := false
	for _, e := range h {
		named = named || e.Actor == "plus-identities"
	}
	if !named {
		t.Fatalf("no history entry names the rewrite: %+v", h)
	}
}
