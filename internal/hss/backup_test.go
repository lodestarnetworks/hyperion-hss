package hss

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"lodestarnetworks.co.uk/hyperion/internal/backup"
	"lodestarnetworks.co.uk/hyperion/internal/config"
)

func apiDo(t *testing.T, cl *http.Client, s *Server, method, path string, body io.Reader, want int) []byte {
	t.Helper()
	req, _ := http.NewRequest(method, "http://"+s.HTTPAddr.String()+path, body)
	req.Header.Set("X-HSS-CSRF", "1")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != want {
		t.Fatalf("%s %s = %d, want %d: %s", method, path, resp.StatusCode, want, raw)
	}
	return raw
}

func TestBackupRestoreAcrossMasterKeysAndRevert(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "backup.key")
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	if err := os.WriteFile(keyFile, []byte(hex.EncodeToString(k)), 0o600); err != nil {
		t.Fatal(err)
	}
	withBackups := func(c *config.Config) {
		c.Backup.Directory = filepath.Join(t.TempDir(), "backups")
		c.Backup.KeyFile = keyFile
	}
	src := startHSSWith(t, withBackups)
	ctx := context.Background()
	cl := login(t, src)

	// History: an MSISDN change by the admin, then a revert.
	var sub map[string]any
	getJSON(t, cl, src, "/api/v1/subscribers/999700000000002", &sub)
	if inner, ok := sub["subscriber"].(map[string]any); ok {
		sub = inner
	}
	sub["label"] = "Renamed router"
	b, _ := json.Marshal(sub)
	apiDo(t, cl, src, http.MethodPut, "/api/v1/subscribers/999700000000002", bytes.NewReader(b), 200)
	var hist struct {
		Items []struct {
			Seq    int64           `json:"seq"`
			Actor  string          `json:"actor"`
			Op     string          `json:"op"`
			Before json.RawMessage `json:"before"`
		} `json:"items"`
	}
	getJSON(t, cl, src, "/api/v1/history?kind=subscriber&id=999700000000002", &hist)
	if len(hist.Items) == 0 || hist.Items[0].Actor != "admin" || hist.Items[0].Op != "update" || !bytes.Contains(hist.Items[0].Before, []byte("Demo router")) {
		t.Fatalf("history = %+v", hist.Items)
	}
	seq := strconv.FormatInt(hist.Items[0].Seq, 10)
	apiDo(t, cl, src, http.MethodPost, "/api/v1/history/"+seq+"/revert", nil, 200)
	if got, _ := src.Core.Store.Subscriber(ctx, "999700000000002"); got.Label != "Demo router" {
		t.Fatalf("revert left label %q", got.Label)
	}
	// Reverting the same entry again is refused: the document changed since.
	apiDo(t, cl, src, http.MethodPost, "/api/v1/history/"+seq+"/revert", nil, 409)
	// Key material never appears in the history.
	var all struct {
		Items []struct {
			Kind   string          `json:"kind"`
			After  json.RawMessage `json:"after"`
			Before json.RawMessage `json:"before"`
		} `json:"items"`
	}
	getJSON(t, cl, src, "/api/v1/history?kind=secret&limit=5", &all)
	for _, e := range all.Items {
		if bytes.Contains(e.After, []byte(`"sealed":"`)) && !bytes.Contains(e.After, []byte(`"sealed":"redacted"`)) {
			t.Fatal("sealed keys exposed through the history")
		}
	}

	// A backup made through the API restores onto a second HSS whose master
	// key is different, with identical Ki/OPc and SQNs.
	var created struct {
		Name      string         `json:"name"`
		Counts    map[string]int `json:"counts"`
		KeyDigest string         `json:"key_digest"`
	}
	if err := json.Unmarshal(apiDo(t, cl, src, http.MethodPost, "/api/v1/backups", nil, 200), &created); err != nil {
		t.Fatal(err)
	}
	if created.Counts["subscriber"] != 6 || created.Counts["secret"] != 6 {
		t.Fatalf("backup counts = %v", created.Counts)
	}
	var list struct {
		Files []struct{ Name string } `json:"files"`
	}
	getJSON(t, cl, src, "/api/v1/backups", &list)
	if len(list.Files) != 1 || list.Files[0].Name != created.Name {
		t.Fatalf("backup list = %+v", list)
	}
	apiDo(t, cl, src, http.MethodPost, "/api/v1/backups/"+created.Name+"/verify", nil, 200)
	apiDo(t, cl, src, http.MethodGet, "/api/v1/backups/..%2Fhss.db", nil, 404)
	bundle := apiDo(t, cl, src, http.MethodGet, "/api/v1/backups/"+created.Name, nil, 200)
	srcSQN, _ := src.Core.Store.GetSQN(ctx, "999700000000001")

	dst := startHSSWith(t, func(c *config.Config) {
		withBackups(c)
		c.Security.MasterKey = hex.EncodeToString(bytes.Repeat([]byte{7}, 32))
	})
	sub3, _ := dst.Core.Store.Subscriber(ctx, "999700000000003")
	sub3.Label = "changed on the new HSS"
	_ = dst.Core.Store.Put(ctx, sub3)
	cl2 := login(t, dst)
	var sum backup.Summary
	if err := json.Unmarshal(apiDo(t, cl2, dst, http.MethodPost, "/api/v1/backups/restore", bytes.NewReader(bundle), 200), &sum); err != nil {
		t.Fatal(err)
	}
	d1, n1, _ := backup.StoreKeyDigest(ctx, src.Core.Store)
	d2, n2, err := backup.StoreKeyDigest(ctx, dst.Core.Store)
	if err != nil || d1 != d2 || n1 != n2 || sum.KeyDigest != d1 {
		t.Fatalf("key digests differ after restore: %s/%d vs %s/%d (%v)", d1, n1, d2, n2, err)
	}
	if v, _ := dst.Core.Store.GetSQN(ctx, "999700000000001"); v < srcSQN {
		t.Fatalf("SQN went backwards: %d < %d", v, srcSQN)
	}
	if got, _ := dst.Core.Store.Subscriber(ctx, "999700000000003"); got.Label != "Field test SIM" {
		t.Fatalf("merge did not apply the bundle's subscriber: %q", got.Label)
	}
	// A bundle tampered in its last chunk is rejected before anything is
	// written, even though earlier chunks are intact.
	sub3.Label = "must survive"
	_ = dst.Core.Store.Put(ctx, sub3)
	bad := append([]byte(nil), bundle...)
	bad[len(bad)-20] ^= 0x40
	apiDo(t, cl2, dst, http.MethodPost, "/api/v1/backups/restore", bytes.NewReader(bad), 422)
	if got, _ := dst.Core.Store.Subscriber(ctx, "999700000000003"); got.Label != "must survive" {
		t.Fatalf("a rejected bundle was partly applied: %q", got.Label)
	}
}

func TestGeneratedAdminPasswordStaysOutOfLogs(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Site.ID = "pw-test"
	cfg.Diameter.OriginHost, cfg.Diameter.OriginRealm = "hss01.cnf.test", "cnf.test"
	cfg.Diameter.Listen = []config.Listener{{Transport: "tcp", Address: "127.0.0.1:0"}}
	cfg.Database.DSN = filepath.Join(dir, "hss.db")
	cfg.HTTP.Listen = "127.0.0.1:0"
	cfg.Security.AdminPassword = ""
	var logs bytes.Buffer
	s, err := New(context.Background(), cfg, slog.New(slog.NewTextHandler(&logs, nil)), "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer s.Shutdown(context.Background())
	pw, err := os.ReadFile(filepath.Join(dir, "initial-admin-password"))
	if err != nil || len(bytes.TrimSpace(pw)) < 16 {
		t.Fatalf("password file = %q %v", pw, err)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "initial-admin-password")); fi.Mode().Perm() != 0o600 {
		t.Fatalf("password file mode %v", fi.Mode().Perm())
	}
	if bytes.Contains(logs.Bytes(), bytes.TrimSpace(pw)) {
		t.Fatal("generated password written to the log")
	}
	loginAs(t, s, "admin", string(bytes.TrimSpace(pw)))
}
