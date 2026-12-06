package backup

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"path/filepath"
	"testing"

	"lodestarnetworks.co.uk/hyperion/internal/model"
	"lodestarnetworks.co.uk/hyperion/internal/secret"
	"lodestarnetworks.co.uk/hyperion/internal/store"
)

func newStore(t *testing.T, site string) (*store.Store, []byte) {
	t.Helper()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	sealer, err := secret.NewSealer(key)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(context.Background(), store.Options{Driver: "sqlite", DSN: filepath.Join(t.TempDir(), "hss.db"), Site: site, Sealer: sealer})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st, key
}

func seed(t *testing.T, st *store.Store, n int) {
	t.Helper()
	ctx := store.WithActor(context.Background(), "tester")
	if err := st.Put(ctx, &model.Member{ID: "lodestar", Name: "Lodestar Networks", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	if err := st.Put(ctx, &model.APNProfile{ID: "lodestar-internet", MemberID: "lodestar", APN: "internet", ContextID: 1, PDNType: "ipv4", QCI: 9, ARPPriority: 9}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		imsi := "99970000000" + string(rune('0'+i/1000%10)) + string(rune('0'+i/100%10)) + string(rune('0'+i/10%10)) + string(rune('0'+i%10))
		sub := &model.Subscriber{IMSI: imsi, MemberID: "lodestar", Status: "active", Auth: model.AuthProfile{Algorithm: "milenage", AMF: "8000", OPType: "opc", KeySet: true},
			EPS: model.EPSProfile{Enabled: true, APNs: []string{"lodestar-internet"}, DefaultAPN: "lodestar-internet"}}
		if err := st.Put(ctx, sub); err != nil {
			t.Fatal(err)
		}
		k, opc := make([]byte, 16), make([]byte, 16)
		_, _ = rand.Read(k)
		_, _ = rand.Read(opc)
		if err := st.PutSecrets(ctx, "lodestar", &model.Secrets{IMSI: imsi, K: k, OP: opc, SIM: map[string]string{"adm1": "12345678"}}); err != nil {
			t.Fatal(err)
		}
		if err := st.SetSQN(ctx, imsi, uint64(1000+i)<<5); err != nil {
			t.Fatal(err)
		}
	}
	_ = st.SetMeta(ctx, "udm.nf_instance_id", "f5e0c4c2-0000-4000-8000-000000000001")
	st.Audit(ctx, model.AuditEntry{Actor: "tester", Action: "seed", Entity: "demo"})
}

func bundle(t *testing.T, st *store.Store, k Key) []byte {
	t.Helper()
	old := chunkSize
	chunkSize = 512 // many chunks, so ordering and the final-chunk flag are exercised
	defer func() { chunkSize = old }()
	var buf bytes.Buffer
	w, err := NewWriter(&buf, k, Header{Site: st.Site(), Version: "test", Source: "hyperion"})
	if err != nil {
		t.Fatal(err)
	}
	if err := FromStore(context.Background(), st, w, true); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if w.Chunks() < 3 {
		t.Fatalf("only %d chunks written", w.Chunks())
	}
	return buf.Bytes()
}

func TestRoundTripToNewMasterKey(t *testing.T) {
	ctx := context.Background()
	src, srcKey := newStore(t, "site-a")
	seed(t, src, 150)
	data := bundle(t, src, Key{Material: srcKey})
	if bytes.Contains(data, []byte("lodestar-internet")) {
		t.Fatal("bundle body is not encrypted")
	}
	wantDigest, n, err := StoreKeyDigest(ctx, src)
	if err != nil || n != 150 {
		t.Fatalf("digest: %d %v", n, err)
	}

	dst, _ := newStore(t, "site-b") // different master key
	r, err := Open(bytes.NewReader(data), Key{Material: srcKey})
	if err != nil {
		t.Fatal(err)
	}
	sum, err := Restore(ctx, dst, r, RestoreOptions{Replace: true})
	if err != nil {
		t.Fatal(err)
	}
	if sum.Counts["subscriber"] != 150 || sum.Counts["secret"] != 150 || sum.Counts["sqn"] != 150 || sum.KeyDigest != wantDigest {
		t.Fatalf("summary = %+v", sum)
	}
	got, _, err := StoreKeyDigest(ctx, dst)
	if err != nil || got != wantDigest {
		t.Fatalf("restored keys differ: %v", err)
	}
	a, _ := src.GetSecrets(ctx, "999700000000042")
	b, err := dst.GetSecrets(ctx, "999700000000042")
	if err != nil || !bytes.Equal(a.K, b.K) || !bytes.Equal(a.OP, b.OP) || b.SIM["adm1"] != "12345678" {
		t.Fatalf("secrets not carried: %v", err)
	}
	if v, _ := dst.GetSQN(ctx, "999700000000042"); v != uint64(1042)<<5 {
		t.Fatalf("SQN = %d", v)
	}
	if v, _ := dst.GetMeta(ctx, "udm.nf_instance_id"); v == "" {
		t.Fatal("metadata not restored")
	}
	if log, _ := dst.AuditLog(ctx, "", 10, 0); len(log) == 0 || log[0].Action != "seed" {
		t.Fatalf("audit = %+v", log)
	}

	// Merging an older bundle never moves an SQN backwards.
	_ = dst.SetSQN(ctx, "999700000000042", uint64(5000)<<5)
	r, _ = Open(bytes.NewReader(data), Key{Material: srcKey})
	if _, err := Restore(ctx, dst, r, RestoreOptions{}); err != nil {
		t.Fatal(err)
	}
	if v, _ := dst.GetSQN(ctx, "999700000000042"); v != uint64(5000)<<5 {
		t.Fatalf("merge moved SQN back to %d", v>>5)
	}
}

func TestBundleIntegrity(t *testing.T) {
	src, key := newStore(t, "site-a")
	seed(t, src, 20)
	data := bundle(t, src, Key{Material: key})
	drain := func(b []byte, k Key) error {
		r, err := Open(bytes.NewReader(b), k)
		if err != nil {
			return err
		}
		for {
			if _, err := r.Next(); err != nil {
				if errors.Is(err, io.EOF) {
					return nil
				}
				return err
			}
		}
	}
	if err := drain(data, Key{Material: key}); err != nil {
		t.Fatalf("intact bundle: %v", err)
	}
	other := make([]byte, 32)
	_, _ = rand.Read(other)
	if err := drain(data, Key{Material: other}); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("wrong key: %v", err)
	}
	tampered := append([]byte(nil), data...)
	tampered[len(tampered)/2] ^= 1
	if err := drain(tampered, Key{Material: key}); err == nil {
		t.Fatal("tampering not detected")
	}
	if err := drain(data[:len(data)-40], Key{Material: key}); err == nil {
		t.Fatal("truncation not detected")
	}
	if err := drain(append(append([]byte(nil), data...), 0), Key{Material: key}); err == nil {
		t.Fatal("trailing data not detected")
	}
	if err := drain([]byte("PGDMP not a bundle"), Key{Material: key}); !errors.Is(err, ErrNotBundle) {
		t.Fatalf("foreign file: %v", err)
	}
	pass := Key{Material: []byte("correct horse battery staple"), Passphrase: true}
	pdata := bundle(t, src, pass)
	if err := drain(pdata, pass); err != nil {
		t.Fatalf("passphrase bundle: %v", err)
	}
	if err := drain(pdata, Key{Material: []byte("wrong horse battery staple"), Passphrase: true}); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("wrong passphrase: %v", err)
	}
}

func TestHistoryAndRevertData(t *testing.T) {
	ctx := store.WithActor(context.Background(), "alice")
	st, _ := newStore(t, "site-a")
	sub := &model.Subscriber{IMSI: "999700000000001", MemberID: "lodestar", Status: "active", MSISDN: "447700900001"}
	if err := st.Put(ctx, sub); err != nil {
		t.Fatal(err)
	}
	sub.MSISDN = "447700900099"
	if err := st.Put(ctx, sub); err != nil {
		t.Fatal(err)
	}
	if err := st.Put(ctx, sub); err != nil { // no content change, no entry
		t.Fatal(err)
	}
	_ = st.Put(ctx, &model.EPSState{IMSI: "999700000000001", MMEHost: "mme1"}) // serving state is not tracked
	h, err := st.History(ctx, store.HistoryFilter{Kind: model.KindSubscriber, ID: "999700000000001"})
	if err != nil || len(h) != 2 {
		t.Fatalf("history = %d entries, %v", len(h), err)
	}
	if h[0].Op != "update" || h[0].Actor != "alice" || h[1].Op != "create" || !bytes.Contains(h[0].Before, []byte("447700900001")) {
		t.Fatalf("entries = %+v %+v", h[0], h[1])
	}
	if all, _ := st.History(ctx, store.HistoryFilter{}); len(all) != 2 {
		t.Fatalf("untracked kinds recorded: %d", len(all))
	}
}
