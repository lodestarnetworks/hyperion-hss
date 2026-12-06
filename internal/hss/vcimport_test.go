package hss

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/backup"
	"lodestarnetworks.co.uk/hyperion/internal/config"
	d "lodestarnetworks.co.uk/hyperion/internal/diameter"
	"lodestarnetworks.co.uk/hyperion/internal/ims"
	"lodestarnetworks.co.uk/hyperion/internal/model"
	"lodestarnetworks.co.uk/hyperion/internal/store"
	"lodestarnetworks.co.uk/hyperion/internal/vcimport"
	"lodestarnetworks.co.uk/hyperion/internal/vcimport/vctest"
)

func TestImportVectorCore(t *testing.T) {
	ctx := context.Background()
	src, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "vectorcore.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	if err := vctest.Create(src, testK, testOPc); err != nil {
		t.Fatal(err)
	}
	vc, err := vcimport.ParseConfig([]byte(vctest.Config))
	if err != nil {
		t.Fatal(err)
	}
	if dsn, _ := vc.DSN(); !strings.HasPrefix(dsn, "postgres://vectorcore:") || !strings.Contains(dsn, "@localhost:5432/hss") {
		t.Fatal("DSN not built from the database section")
	}
	plan, err := vc.Plan("lab", "Example operator (imported)", []string{vctest.IMSIActive, vctest.IMSIDisabled})
	if err != nil {
		t.Fatal(err)
	}
	if plan.MNC != "77" || plan.IMSDomain != "ims.mnc077.mcc999.3gppnetwork.org" || !plan.GSUP || !plan.FiveG {
		t.Fatalf("plan = %+v", plan)
	}

	s := startHSS(t)
	key, _ := s.BackupKey()
	var buf bytes.Buffer
	w, err := backup.NewWriter(&buf, key, backup.Header{Source: "vectorcore", Site: "lab-site"})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := vcimport.Import(ctx, src, false, plan, w)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := w.Close()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int{"subscriber": 2, "secret": 3, "sqn": 2, "sim": 3, "apn_profile": 2, "charging_rule": 1, "ims_profile": 2,
		"ims_state": 1, "eps_state": 1, "equipment": 2, "imei": 2, "tac": 2, "audit": 2, "member": 1, "meta": 1}
	for k, n := range want {
		if tr.Counts[k] != n {
			t.Errorf("%s: %d, want %d", k, tr.Counts[k], n)
		}
	}
	if !slices.ContainsFunc(rep.Warnings, func(s string) bool { return strings.Contains(s, "not used by any IMS subscriber") }) {
		t.Errorf("warnings = %v", rep.Warnings)
	}
	// The digest a VectorCore PostgreSQL would compute from its own auc rows.
	var src0 backup.KeyDigest
	for _, a := range []struct{ imsi, k, opc string }{
		{vctest.IMSIActive, hex.EncodeToString(testK), hex.EncodeToString(testOPc)},
		{vctest.IMSIDisabled, vctest.OtherKeyHex, vctest.OtherOPcHex}, {vctest.IMSISpare, vctest.OtherOPcHex, vctest.OtherKeyHex}} {
		k, _ := hex.DecodeString(a.k)
		o, _ := hex.DecodeString(a.opc)
		src0.Add(a.imsi, k, o)
	}
	if tr.KeyDigest != src0.Sum() {
		t.Fatal("bundle key digest differs from the source rows")
	}

	r, err := backup.Open(&buf, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := backup.Restore(ctx, s.Core.Store, r, backup.RestoreOptions{Audit: true}); err != nil {
		t.Fatal(err)
	}
	s.Core.Policy.Invalidate()
	var after backup.KeyDigest
	for _, imsi := range []string{vctest.IMSIActive, vctest.IMSIDisabled, vctest.IMSISpare} {
		sec, err := s.Core.Store.GetSecrets(ctx, imsi)
		if err != nil {
			t.Fatalf("keys of %s: %v", imsi, err)
		}
		after.Add(imsi, sec.K, sec.OP)
	}
	if after.Sum() != src0.Sum() {
		t.Fatal("Ki/OPc changed in the migration")
	}

	sub, err := s.Core.Store.Subscriber(ctx, vctest.IMSIActive)
	if err != nil {
		t.Fatal(err)
	}
	if sub.MSISDN != vctest.MSISDNActive || !slices.Equal(sub.AMSISDNs, []string{vctest.MSISDNExtra}) || sub.Status != "active" ||
		!slices.Equal(sub.EPS.APNs, []string{"lab-internet", "lab-ims"}) || sub.EPS.DefaultAPN != "lab-internet" ||
		sub.EPS.StaticIPs["lab-internet"] != "198.51.100.17" || sub.EPS.PeriodicTAUTimer != 300 || sub.EPS.NetworkAccessMode != "packet_and_circuit" ||
		!sub.Roaming.Allowed || sub.Attributes["billing_ref"] != "TEST-0017" || sub.ICCID != "8999900000000000170" || !sub.Auth.KeySet ||
		sub.IMS.IMPI != "999770000000017@ims.mnc077.mcc999.3gppnetwork.org" || len(sub.IMS.IMPUs) != 3 || !sub.FiveG.Enabled {
		t.Fatalf("subscriber = %+v", sub)
	}
	if stopped, _ := s.Core.Store.Subscriber(ctx, vctest.IMSIDisabled); stopped.Status != "suspended" || stopped.EPS.NetworkAccessMode != "packet_only" || stopped.Roaming.Allowed {
		t.Fatalf("disabled subscriber = %+v", stopped)
	}
	sec, _ := s.Core.Store.GetSecrets(ctx, vctest.IMSIActive)
	if sec.SIM["lpa"] == "" || sec.SIM["pin1"] != "1234" || sec.SIM["adm1"] != "87654321" {
		t.Fatal("card secrets not migrated")
	}
	if card, err := store.Get[model.SIMCard](ctx, s.Core.Store, vctest.IMSISpare); err != nil || card.MemberID != "lab" {
		t.Fatalf("spare SIM: %v", err)
	}
	if found, err := s.Core.Store.SubscriberByIMPU(ctx, "sip:+"+vctest.MSISDNActive+"@ims.mnc077.mcc999.3gppnetwork.org"); err != nil || found.IMSI != vctest.IMSIActive {
		t.Fatalf("template IMPU not indexed: %v", err)
	}
	load := func(id string) *model.IMSServiceProfile {
		p, _ := store.Get[model.IMSServiceProfile](ctx, s.Core.Store, id)
		return p
	}
	if x := ims.Subscription(sub, sub.IMS.IMPUs, load); !strings.Contains(x, "<ServerName>sip:tas.ims.mnc077.mcc999.3gppnetwork.org</ServerName>") {
		t.Fatalf("Cx user data:\n%s", x)
	}
	st, _ := s.Core.Store.EPSState(ctx, vctest.IMSIActive)
	if st == nil || st.MMEHost != "mme01.epc.mnc077.mcc999.3gppnetwork.org" || st.Location == nil || st.Location.TAC != "0001" {
		t.Fatalf("serving state = %+v", st)
	}
	if v := s.Core.EquipmentStatus(ctx, "lab", "350000001234567", vctest.IMSIActive); v != "blacklisted" {
		t.Fatalf("regex EIR rule: %s", v)
	}
	if v := s.Core.EquipmentStatus(ctx, "lab", "490154203237518", ""); v != "greylisted" {
		t.Fatalf("exact EIR rule: %s", v)
	}
	if h, _ := s.Core.Store.IMEIHistory(ctx, vctest.IMSIActive, "", 10); len(h) != 2 || !slices.ContainsFunc(h, func(x store.IMEISighting) bool { return x.Make == "Hyperion" }) {
		t.Fatalf("IMEI history = %+v", h)
	}
	mem, _ := s.Core.Policy.Member(ctx, "lab")
	if mem == nil || len(mem.RoamingRules) != 2 || mem.RoamingRuleFor("23415") == nil || mem.RoamingRuleFor("23415").Allow || mem.NumberRangeFor(vctest.MSISDNExtra) == nil {
		t.Fatalf("member = %+v", mem)
	}
	if log, _ := s.Core.Store.AuditLog(ctx, "", 100, 0); !slices.ContainsFunc(log, func(e model.AuditEntry) bool { return e.Actor == "vectorcore" }) ||
		slices.ContainsFunc(log, func(e model.AuditEntry) bool { return strings.Contains(e.Detail, "secret") }) {
		t.Fatal("operation log not imported safely")
	}
	if v, _ := s.Core.Store.GetMeta(ctx, "udm.nf_instance_id"); v != "6f0a1b2c-0000-4000-8000-0000000000aa" {
		t.Fatalf("NF instance id = %q", v)
	}

	// SQN continuity: the first vector after the swap is SEQ 355 (VectorCore stopped at 354).
	mme := newElement(t, s, "mme01.epc.mnc077.mcc999.3gppnetwork.org", "epc.mnc077.mcc999.3gppnetwork.org", map[d.AppSpec][]uint32{{ID: d.AppS6a, Vendor: 10415}: {d.CmdCancelLocation}})
	aia := mme.send(t, d.AppS6a, d.CmdAuthenticationInfo, "epc.mnc077.mcc999.3gppnetwork.org", d.UserName.Str(vctest.IMSIActive), plmnAVP("999", "77"),
		d.RequestedEUTRANAuthInfo.Group(d.NumberOfRequestedVectors.U32(1)))
	v := aia.Path(d.AuthenticationInfo, d.EUTRANVector)
	if v == nil {
		t.Fatalf("AIA result %d", result(aia))
	}
	if sqn := usimCheck(t, v.Child(d.RAND).Bytes(), v.Child(d.AUTN).Bytes(), v.Child(d.XRES).Bytes(), true); sqn>>5 != vctest.ImportedSQN>>5+1 {
		t.Fatalf("first SEQ after migration = %d, want %d", sqn>>5, vctest.ImportedSQN>>5+1)
	}

	// The generated configuration keeps VectorCore's identity and listeners.
	hc := vc.HyperionConfig(plan, "lab-site", "/etc/hyperion-hss/master.key", "/var/lib/hyperion-hss/hyperion.db", "/var/backups/hyperion-hss")
	y, err := vcimport.RenderConfig(hc, "test")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(y, []byte("not-a-real")) {
		t.Fatal("VectorCore credentials leaked into the Hyperion configuration")
	}
	path := filepath.Join(t.TempDir(), "hyperion.yaml")
	_ = os.WriteFile(path, y, 0o600)
	got, err := config.Load(path)
	if err != nil {
		t.Fatalf("generated config does not load: %v\n%s", err, y)
	}
	if got.Diameter.OriginHost != "hss01.epc.mnc077.mcc999.3gppnetwork.org" || len(got.Diameter.Listen) != 2 || got.Diameter.Listen[1].Transport != "sctp" ||
		got.Diameter.Listen[0].Address != "192.0.2.2:3868" || got.Diameter.DSCP != 26 || got.Diameter.WatchdogInterval.Duration != 20*time.Second ||
		!got.GSUP.Enabled || got.GSUP.Listen != "192.0.2.2:4222" || !got.PCRF.Enabled || got.PCRF.IPv6Prefixes[0] != "2001:db8:45::/48" ||
		got.PCRF.UplinkFlowMode != "flip" || !got.FiveG.UDM.Enabled || got.FiveG.UDM.Listen != "192.0.2.2:7777" ||
		got.FiveG.UDM.NRF != "http://192.0.2.30:7777" || got.FiveG.UDM.NFInstanceID != "6f0a1b2c-0000-4000-8000-0000000000aa" ||
		got.HTTP.Listen != "127.0.0.1:8081" || len(got.Diameter.Peers) != 2 || got.Security.MasterKeyFile != "/etc/hyperion-hss/master.key" {
		t.Fatalf("generated config:\n%s", y)
	}
}

// TestVectorCoreCompatAPI reads imported VectorCore subscribers back
// through the VectorCore-compatible native API, as the tools that used to
// query VectorCore do: X-API-Key, {total, items} paging and original ids.
func TestVectorCoreCompatAPI(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	key := strings.Repeat("Ab3_", 16)
	keyFile := filepath.Join(dir, "hss-native-api-key")
	if err := os.WriteFile(keyFile, []byte(key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := startHSSWith(t, func(c *config.Config) {
		c.Compat.VectorCoreAPI = config.VectorCoreAPI{Enabled: true, APIKeyFiles: []string{keyFile, filepath.Join(dir, "missing")}}
		c.PCRF.Enabled = true
	})
	src, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "vectorcore.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	if err := vctest.Create(src, testK, testOPc); err != nil {
		t.Fatal(err)
	}
	vc, _ := vcimport.ParseConfig([]byte(vctest.Config))
	plan, err := vc.Plan("lab", "Lodestar", []string{vctest.IMSIActive, vctest.IMSIDisabled})
	if err != nil {
		t.Fatal(err)
	}
	bk, _ := s.BackupKey()
	var buf bytes.Buffer
	w, _ := backup.NewWriter(&buf, bk, backup.Header{Source: "vectorcore"})
	if _, err := vcimport.Import(ctx, src, false, plan, w); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Close(); err != nil {
		t.Fatal(err)
	}
	r, _ := backup.Open(&buf, bk)
	if _, err := backup.Restore(ctx, s.Core.Store, r, backup.RestoreOptions{}); err != nil {
		t.Fatal(err)
	}

	get := func(path, apiKey string, want int) map[string]any {
		t.Helper()
		req, _ := http.NewRequest("GET", "http://"+s.HTTPAddr.String()+path, nil)
		if apiKey != "" {
			req.Header.Set("X-API-Key", apiKey)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var doc map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&doc)
		if resp.StatusCode != want || resp.Header.Get("Content-Type") != "application/json" {
			t.Fatalf("GET %s = %d %s, want %d: %v", path, resp.StatusCode, resp.Header.Get("Content-Type"), want, doc)
		}
		return doc
	}
	get("/api/v1/subscriber", "", http.StatusUnauthorized)
	get("/api/v1/subscriber", strings.Repeat("x", 64), http.StatusUnauthorized)
	get("/api/v1/subscriber?limit=0", key, http.StatusUnprocessableEntity)

	// Page through every subscriber two at a time, as the routing sync does.
	var ids []int64
	byIMSI := map[string]map[string]any{}
	total := -1
	for offset := 0; total < 0 || offset < total; offset += 2 {
		doc := get(fmt.Sprintf("/api/v1/subscriber?limit=2&offset=%d", offset), key, http.StatusOK)
		n := int(doc["total"].(float64))
		if total >= 0 && n != total {
			t.Fatal("total changed between pages")
		}
		total = n
		for _, it := range doc["items"].([]any) {
			m := it.(map[string]any)
			ids = append(ids, int64(m["subscriber_id"].(float64)))
			byIMSI[m["imsi"].(string)] = m
		}
	}
	if len(ids) != total || total != 8 || !slices.IsSorted(ids) {
		t.Fatalf("paged ids = %v of %d", ids, total)
	}
	a := byIMSI[vctest.IMSIActive]
	if a["subscriber_id"] != 1.0 || a["auc_id"] != 1.0 || a["enabled"] != true || a["msisdn"] != vctest.MSISDNActive || a["default_apn"] != 1.0 ||
		a["subscribed_rau_tau_timer"] != 300.0 || a["serving_mme"] != "mme01.epc.mnc077.mcc999.3gppnetwork.org" ||
		!strings.HasSuffix(a["last_modified"].(string), "Z") {
		t.Fatalf("active subscriber = %v", a)
	}
	if d := byIMSI[vctest.IMSIDisabled]; d["subscriber_id"] != 2.0 || d["enabled"] != false || d["auc_id"] != 2.0 {
		t.Fatalf("disabled subscriber = %v", d)
	}
	if demo := byIMSI["999700000000001"]; demo["subscriber_id"] != 999700000000001.0 {
		t.Fatalf("Hyperion-native subscriber id = %v", demo["subscriber_id"])
	}

	ims := get("/api/v1/ims_subscriber?limit=1000&offset=0", key, http.StatusOK)
	var imported map[string]any
	for _, it := range ims["items"].([]any) {
		if m := it.(map[string]any); m["imsi"] == vctest.IMSIActive {
			imported = m
		}
	}
	if imported == nil || imported["ims_subscriber_id"] != 1.0 || imported["msisdn"] != vctest.MSISDNActive ||
		imported["msisdn_list"] != vctest.MSISDNActive+","+vctest.MSISDNExtra || imported["ifc_profile_id"] != 1.0 {
		t.Fatalf("IMS subscriber = %v", imported)
	}
	if h := get("/api/v1/oam/health", key, http.StatusOK); h["status"] != "ok" || h["uptime_seconds"] == nil {
		t.Fatalf("health = %v", h)
	}
	// Hyperion's own API is unaffected.
	get("/api/v1/subscribers", key, http.StatusUnauthorized)

	// The Gx session VectorCore's PCRF held carries over: the PGW's update
	// is accepted and the P-CSCF binds a VoLTE call to the UE's address.
	const sid, pgwHost, pgwRealm = "pgw01.epc.mnc077.mcc999.3gppnetwork.org;4711;99", "pgw01.epc.mnc077.mcc999.3gppnetwork.org", "epc.mnc077.mcc999.3gppnetwork.org"
	if ps, err := store.Get[model.PolicySession](ctx, s.Core.Store, sid); err != nil || ps.UEIPv4 != "203.0.113.17" || ps.IMSI != vctest.IMSIActive || ps.APN != "ims" {
		t.Fatalf("imported Gx session = %+v %v", ps, err)
	}
	gx := d.AppSpec{ID: d.AppGx, Vendor: d.Vendor3GPP}
	rx := d.AppSpec{ID: d.AppRx, Vendor: d.Vendor3GPP}
	pgw := newElement(t, s, pgwHost, pgwRealm, map[d.AppSpec][]uint32{gx: {d.CmdReAuth}})
	pcscf := newElement(t, s, "pcscf.ims.mnc077.mcc999.3gppnetwork.org", "ims.mnc077.mcc999.3gppnetwork.org", map[d.AppSpec][]uint32{rx: {d.CmdReAuth, d.CmdAbortSession}})
	if a := sessSend(t, pgw, d.AppGx, d.CmdCreditControl, sid, ccr(2, 7, "", "", "")...); result(a) != d.ResultSuccess {
		t.Fatalf("CCR-U for a carried-over session = %d", result(a))
	}
	aar := sessSend(t, pcscf, d.AppRx, d.CmdAA, "pcscf;call;1", d.FramedIPAddress.Raw(net.ParseIP("203.0.113.17").To4()),
		audioMCD(1, "203.0.113.17", "10.10.10.10"))
	if result(aar) != d.ResultSuccess {
		t.Fatalf("AAR on a carried-over session = %d", result(aar))
	}
	if rar := expectReq(t, pgw, d.CmdReAuth); rar.Find(d.ChargingRuleInstall) == nil {
		t.Fatalf("no dedicated bearer installed: %v", rar)
	}
}
