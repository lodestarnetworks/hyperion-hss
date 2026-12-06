package federation

import (
	"context"
	"path/filepath"
	"testing"

	"lodestarnetworks.co.uk/hyperion/internal/model"
	"lodestarnetworks.co.uk/hyperion/internal/store"
)

func TestRoamingRules(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, store.Options{Driver: "sqlite", DSN: filepath.Join(t.TempDir(), "p.db"), Site: "s"})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	home := &model.Member{ID: "lodestar", Name: "Lodestar", Realm: "epc.mnc070.mcc999.3gppnetwork.org", Status: "active", PLMNs: []model.PLMN{{MCC: "999", MNC: "70"}},
		Services: model.Services{EPS: true, Roaming: true},
		RoamingRules: []model.RoamingRule{
			{Name: "No roaming in this network", MCC: "234", MNC: "15", Allow: false, Enabled: true},
			{Name: "UK networks", MCC: "234", MNC: "*", Allow: true, Enabled: true},
			{Name: "disabled", MCC: "208", MNC: "*", Allow: true, Enabled: false},
		}}
	visited := &model.Member{ID: "valley", Name: "Valley", Realm: "epc.mnc030.mcc234.3gppnetwork.org", Status: "active", PLMNs: []model.PLMN{{MCC: "234", MNC: "30"}}, Services: model.Services{EPS: true, Roaming: true}}
	for _, m := range []*model.Member{home, visited} {
		if err := ValidateMember(m); err != nil {
			t.Fatal(err)
		}
		if err := st.Put(ctx, m); err != nil {
			t.Fatal(err)
		}
	}
	p := New(st, Config{})
	sub := &model.Subscriber{IMSI: "999700000000001", MemberID: "lodestar", Status: "active", Roaming: model.RoamingProfile{Allowed: true}}
	for plmn, want := range map[string]bool{
		"99970": true,  // home
		"23410": true,  // external network allowed by the country rule
		"23415": false, // explicitly barred, ahead of the country rule
		"20801": false, // the only French rule is disabled and external roaming is off
		"23430": false, // a federation member still needs an agreement
	} {
		if d := p.CheckAccess(ctx, sub, home, plmn, ServiceData); d.Allowed != want {
			t.Errorf("%s: allowed=%v (%s), want %v", plmn, d.Allowed, d.Reason, want)
		}
	}
	sub.Roaming.Allowed = false
	if d := p.CheckAccess(ctx, sub, home, "23410", ServiceData); d.Allowed {
		t.Fatal("subscriber-level roaming bar ignored")
	}
	if err := ValidateMember(&model.Member{ID: "x", Name: "x", RoamingRules: []model.RoamingRule{{MCC: "23", MNC: "1"}}}); err == nil {
		t.Fatal("malformed rule accepted")
	}
}
