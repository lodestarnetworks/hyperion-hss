package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"lodestarnetworks.co.uk/hyperion/internal/model"
	"lodestarnetworks.co.uk/hyperion/internal/secret"
)

func open(t *testing.T, site string) *Store {
	t.Helper()
	sealer, _ := secret.NewSealer(make([]byte, 32))
	s, err := Open(context.Background(), Options{Driver: "sqlite", DSN: filepath.Join(t.TempDir(), site+".db"), Site: site, Sealer: sealer, Journal: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestDocumentsKeysAndConflicts(t *testing.T) {
	ctx := context.Background()
	s := open(t, "a")
	m := &model.Member{ID: "lodestar", Name: "Lodestar", PLMNs: []model.PLMN{{MCC: "999", MNC: "70"}}, Realm: "epc.mnc070.mcc999.3gppnetwork.org"}
	if err := s.Put(ctx, m); err != nil {
		t.Fatal(err)
	}
	other := &model.Member{ID: "other", PLMNs: []model.PLMN{{MCC: "999", MNC: "70"}}}
	var ce *ConflictError
	if err := s.Put(ctx, other); !errors.As(err, &ce) || ce.KeyKind != "plmn" {
		t.Fatalf("expected PLMN conflict, got %v", err)
	}
	got, err := s.MemberByPLMN(ctx, "99970")
	if err != nil || got.Name != "Lodestar" {
		t.Fatalf("MemberByPLMN = %v, %v", got, err)
	}
	sub := &model.Subscriber{IMSI: "999700000000001", MemberID: "lodestar", MSISDN: "447700900001", Status: "active",
		IMS: model.IMSProfile{IMPI: "999700000000001@ims.mnc070.mcc999.3gppnetwork.org", IMPUs: []model.IMPU{{URI: "sip:+447700900001@ims.mnc070.mcc999.3gppnetwork.org"}}}}
	if err := s.Put(ctx, sub); err != nil {
		t.Fatal(err)
	}
	if x, err := s.SubscriberByMSISDN(ctx, "+447700900001"); err != nil || x.IMSI != sub.IMSI {
		t.Fatalf("by msisdn: %v %v", x, err)
	}
	if x, err := s.SubscriberByIMPU(ctx, "SIP:+447700900001@IMS.mnc070.mcc999.3gppnetwork.org"); err != nil || x.IMSI != sub.IMSI {
		t.Fatalf("by impu: %v %v", x, err)
	}
	if x, err := s.SubscriberByIMPU(ctx, "tel:+447700900001"); err != nil || x.IMSI != sub.IMSI {
		t.Fatalf("by tel uri: %v %v", x, err)
	}
	list, total, err := List[model.Subscriber](ctx, s, Filter{Member: "lodestar", Search: "900001"})
	if err != nil || total != 1 || len(list) != 1 {
		t.Fatalf("list = %d/%d %v", len(list), total, err)
	}
	if err := s.Delete(ctx, sub); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Subscriber(ctx, sub.IMSI); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted subscriber still visible: %v", err)
	}
	if _, err := s.SubscriberByMSISDN(ctx, "447700900001"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted msisdn key still present: %v", err)
	}
}

func TestSQNAdvanceAndMerge(t *testing.T) {
	ctx := context.Background()
	s := open(t, "a")
	last, err := s.AdvanceSQN(ctx, "001010000000001", 1, 3, 5)
	if err != nil || last != (1<<5|3) {
		t.Fatalf("first advance = %x, %v", last, err)
	}
	last, _ = s.AdvanceSQN(ctx, "001010000000001", 4, 9, 5)
	if last>>5 != 5 || last&31 != 9 {
		t.Fatalf("second advance = %x (seq %d ind %d)", last, last>>5, last&31)
	}
	_ = s.MergeSQN(ctx, "001010000000001", 2<<5)
	if v, _ := s.GetSQN(ctx, "001010000000001"); v != last {
		t.Fatalf("merge lowered SQN: %x", v)
	}
	_ = s.MergeSQN(ctx, "001010000000001", 100<<5)
	if v, _ := s.GetSQN(ctx, "001010000000001"); v != 100<<5 {
		t.Fatalf("merge did not raise SQN: %x", v)
	}
}

func TestSecretsSealed(t *testing.T) {
	ctx := context.Background()
	s := open(t, "a")
	if err := s.PutSecrets(ctx, "m", &model.Secrets{IMSI: "001010000000001", K: []byte("0123456789abcdef"), OP: []byte("fedcba9876543210")}); err != nil {
		t.Fatal(err)
	}
	d, _ := Get[model.SecretDoc](ctx, s, "001010000000001")
	if d == nil || len(d.Sealed) < 20 || string(d.Sealed[:3]) != "v1:" {
		t.Fatalf("not sealed: %+v", d)
	}
	sec, err := s.GetSecrets(ctx, "001010000000001")
	if err != nil || string(sec.K) != "0123456789abcdef" {
		t.Fatalf("unseal: %v %v", sec, err)
	}
}

func TestReplicationConvergence(t *testing.T) {
	ctx := context.Background()
	a, b := open(t, "a"), open(t, "b")
	m := &model.Member{ID: "lodestar", Name: "v1", PLMNs: []model.PLMN{{MCC: "999", MNC: "70"}}}
	_ = a.Put(ctx, m)
	_, _ = a.AdvanceSQN(ctx, "999700000000001", 3, 1, 5)
	sync := func(from, to *Store, wm *int64) {
		ch, err := from.Changes(ctx, *wm, 100, to.Site())
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range ch {
			if _, err := to.ApplyChange(ctx, c); err != nil {
				t.Fatal(err)
			}
			*wm = c.Seq
		}
	}
	var wab, wba int64
	sync(a, b, &wab)
	got, err := b.Member(ctx, "lodestar")
	if err != nil || got.Name != "v1" {
		t.Fatalf("replicated member = %v, %v", got, err)
	}
	if v, _ := b.GetSQN(ctx, "999700000000001"); v>>5 != 3 {
		t.Fatalf("replicated sqn = %x", v)
	}
	// Concurrent edits: the later write wins on both sites.
	m1, _ := a.Member(ctx, "lodestar")
	m1.Name = "from-a"
	_ = a.Put(ctx, m1)
	m2, _ := b.Member(ctx, "lodestar")
	m2.Name = "from-b"
	_ = b.Put(ctx, m2)
	sync(a, b, &wab)
	sync(b, a, &wba)
	x, _ := a.Member(ctx, "lodestar")
	y, _ := b.Member(ctx, "lodestar")
	if x.Name != "from-b" || y.Name != "from-b" {
		t.Fatalf("did not converge: a=%s b=%s", x.Name, y.Name)
	}
	if _, err := b.MemberByPLMN(ctx, "99970"); err != nil {
		t.Fatalf("replica lost PLMN key: %v", err)
	}
}
