package hss

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"lodestarnetworks.co.uk/hyperion/internal/auth"
	"lodestarnetworks.co.uk/hyperion/internal/backup"
	"lodestarnetworks.co.uk/hyperion/internal/config"
	"lodestarnetworks.co.uk/hyperion/internal/gsup"
	"lodestarnetworks.co.uk/hyperion/internal/migrate"
	"lodestarnetworks.co.uk/hyperion/internal/model"
	"lodestarnetworks.co.uk/hyperion/internal/store"
	"lodestarnetworks.co.uk/hyperion/internal/vcimport"
)

// osmoSchema is osmo-hlr's sql/hlr.sql (the tables the importer reads).
const osmoSchema = `
CREATE TABLE subscriber (id INTEGER PRIMARY KEY, imsi VARCHAR(15) UNIQUE NOT NULL, msisdn VARCHAR(15) UNIQUE, imeisv VARCHAR,
  imei VARCHAR(14), vlr_number VARCHAR(15), msc_number VARCHAR(15), sgsn_number VARCHAR(15), sgsn_address VARCHAR,
  ggsn_number VARCHAR(15), gmlc_number VARCHAR(15), smsc_number VARCHAR(15), periodic_lu_tmr INTEGER, periodic_rau_tau_tmr INTEGER,
  nam_cs BOOLEAN NOT NULL DEFAULT 1, nam_ps BOOLEAN NOT NULL DEFAULT 1, lmsi INTEGER, ms_purged_cs BOOLEAN NOT NULL DEFAULT 0,
  ms_purged_ps BOOLEAN NOT NULL DEFAULT 0, last_lu_seen TIMESTAMP default NULL, last_lu_seen_ps TIMESTAMP default NULL,
  vlr_via_proxy VARCHAR, sgsn_via_proxy VARCHAR);
CREATE TABLE subscriber_apn (subscriber_id INTEGER, apn VARCHAR(256) NOT NULL);
CREATE TABLE subscriber_multi_msisdn (subscriber_id INTEGER, msisdn VARCHAR(15) NOT NULL);
CREATE TABLE auc_2g (subscriber_id INTEGER PRIMARY KEY, algo_id_2g INTEGER NOT NULL, ki VARCHAR NOT NULL);
CREATE TABLE auc_3g (subscriber_id INTEGER PRIMARY KEY, algo_id_3g INTEGER NOT NULL, k VARCHAR NOT NULL, op VARCHAR, opc VARCHAR,
  sqn INTEGER NOT NULL DEFAULT 0, ind_bitlen INTEGER NOT NULL DEFAULT 5);
`

func restoreBundle(t *testing.T, s *Server, buf *bytes.Buffer, key backup.Key) {
	t.Helper()
	r, err := backup.Open(buf, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := backup.Restore(context.Background(), s.Core.Store, r, backup.RestoreOptions{Audit: true}); err != nil {
		t.Fatal(err)
	}
	s.Core.Policy.Invalidate()
}

func TestImportOsmoHLR(t *testing.T) {
	ctx := context.Background()
	src, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "hlr.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	k, opc := hex.EncodeToString(testK), hex.EncodeToString(testOPc)
	op := "cdc202d5123e20f62b6d676ac72cb318" // TS 35.207 test set 1 OP, from which OPc follows
	for _, q := range []string{osmoSchema,
		`INSERT INTO subscriber (id, imsi, msisdn, imei, nam_cs, nam_ps) VALUES (1, '901700000000001', '1001', '00101003000002', 1, 1)`,
		`INSERT INTO subscriber (id, imsi, msisdn, nam_cs, nam_ps) VALUES (2, '901700000000002', '1002', 1, 0)`,
		`INSERT INTO subscriber (id, imsi, msisdn) VALUES (3, '901700000000003', '1003')`,
		`INSERT INTO subscriber (id, imsi) VALUES (4, '901700000000004')`,
		`INSERT INTO subscriber_multi_msisdn VALUES (1, '1101')`,
		`INSERT INTO subscriber_apn VALUES (2, 'iot.example')`,
		`INSERT INTO auc_3g (subscriber_id, algo_id_3g, k, opc, sqn, ind_bitlen) VALUES (1, 5, '` + k + `', '` + opc + `', 32064, 5)`,
		`INSERT INTO auc_3g (subscriber_id, algo_id_3g, k, op) VALUES (2, 5, '` + k + `', '` + op + `')`,
		`INSERT INTO auc_3g (subscriber_id, algo_id_3g, k) VALUES (4, 4, '000102030405060708090a0b0c0d0e0f')`,
		`INSERT INTO auc_2g (subscriber_id, algo_id_2g, ki) VALUES (3, 1, '000102030405060708090a0b0c0d0e0f')`,
	} {
		if _, err := src.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	s := startHSSWith(t, func(c *config.Config) { c.GSUP.Enabled, c.GSUP.Listen = true, "127.0.0.1:0" })
	plan, err := vcimport.BuildPlan("osmo", "Osmocom lab", "901", "70", "", []string{"901700000000001"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	plan.Services.Legacy = true
	key, _ := s.BackupKey()
	var buf bytes.Buffer
	w, _ := backup.NewWriter(&buf, key, backup.Header{Source: "osmo-hlr"})
	rep, err := migrate.OsmoHLR(ctx, src, plan, migrate.OsmoOptions{}, w)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := w.Close()
	if err != nil {
		t.Fatal(err)
	}
	if tr.Counts["subscriber"] != 4 || tr.Counts["secret"] != 3 || tr.Counts["apn_profile"] != 2 || tr.Counts["sqn"] != 1 {
		t.Fatalf("counts = %v", tr.Counts)
	}
	if !slices.ContainsFunc(rep.Warnings, func(w string) bool { return strings.Contains(w, "901700000000003") && strings.Contains(w, "COMP128v1") }) {
		t.Fatalf("warnings = %v", rep.Warnings)
	}
	restoreBundle(t, s, &buf, key)

	sub, err := s.Core.Store.Subscriber(ctx, "901700000000001")
	if err != nil || sub.MSISDN != "1001" || !slices.Equal(sub.AMSISDNs, []string{"1101"}) || sub.EPS.NetworkAccessMode != "packet_and_circuit" ||
		!sub.EPS.Enabled || sub.EPS.DefaultAPN != "osmo-internet" {
		t.Fatalf("subscriber 1 = %+v %v", sub, err)
	}
	if sub2, err := s.Core.Store.Subscriber(ctx, "901700000000002"); err != nil || sub2.EPS.Enabled || sub2.EPS.DefaultAPN != "osmo-iot.example" {
		subs, _, _ := store.List[model.Subscriber](ctx, s.Core.Store, store.Filter{Member: "osmo"})
		for _, x := range subs {
			t.Logf("%s %+v", x.IMSI, x.EPS)
		}
		t.Fatalf("subscriber 2: %v", err)
	}
	if sec, err := s.Core.Store.GetSecrets(ctx, "901700000000002"); err != nil || !bytes.Equal(sec.OP, testOPc) {
		t.Fatalf("OPc not derived from OP: %v", err)
	}
	if sub4, _ := s.Core.Store.Subscriber(ctx, "901700000000004"); sub4.Auth.Algorithm != "xor" {
		t.Fatalf("XOR-3G subscriber = %+v", sub4.Auth)
	}

	// The imported SIM authenticates over GSUP and the SQN moves forward.
	msc := dialIPA(t, s.GSUPAddr.String(), "MSC-OSMO", true)
	msc.send(req(gsup.MsgSendAuthInfoReq, "901700000000001", gsup.IE{Tag: gsup.IECNDomain, Value: []byte{gsup.DomainCS}}))
	q := tuples(t, msc.expect(gsup.MsgSendAuthInfoRes))[0]
	if sqn := usimCheck(t, ieOf(q, gsup.IERAND), ieOf(q, gsup.IEAUTN), ieOf(q, gsup.IERES), false); sqn>>5 <= 32064>>5 {
		t.Fatalf("SQN %d did not continue from osmo-hlr's %d", sqn>>5, 32064>>5)
	}
}

func TestImportOpen5GS(t *testing.T) {
	ctx := context.Background()
	k, opc := hex.EncodeToString(testK), hex.EncodeToString(testOPc)
	export := `[
{"_id":{"$oid":"6650a1b2c3d4e5f601234567"},"imsi":"001010000000001","msisdn":["447700900321","447700900322"],"imeisv":["0010100300000201"],
 "security":{"k":"` + k + `","op":null,"opc":"` + opc + `","amf":"8000","sqn":{"$numberLong":"4096"}},
 "ambr":{"downlink":{"value":1,"unit":3},"uplink":{"value":500,"unit":2}},
 "slice":[{"sst":1,"default_indicator":true,"session":[
   {"name":"internet","type":3,"qos":{"index":9,"arp":{"priority_level":8,"pre_emption_capability":1,"pre_emption_vulnerability":1}},
    "ambr":{"downlink":{"value":1,"unit":3},"uplink":{"value":1,"unit":3}},"ue":{"ipv4":"10.45.0.10"}},
   {"name":"ims","type":3,"qos":{"index":5,"arp":{"priority_level":1,"pre_emption_capability":1,"pre_emption_vulnerability":1}},
    "ambr":{"downlink":{"value":3850,"unit":1},"uplink":{"value":1530,"unit":1}},
    "pcc_rule":[{"flow":[{"direction":2,"description":"permit out udp from 10.200.0.1 to assigned 5060"}],
      "qos":{"index":1,"arp":{"priority_level":2,"pre_emption_capability":2,"pre_emption_vulnerability":2},
             "mbr":{"downlink":{"value":128,"unit":1},"uplink":{"value":128,"unit":1}},"gbr":{"downlink":{"value":64,"unit":1},"uplink":{"value":64,"unit":1}}}}]}]},
  {"sst":2,"sd":"000001","session":[]}],
 "access_restriction_data":32,"subscriber_status":0,"operator_determined_barring":0,"network_access_mode":2,"subscribed_rau_tau_timer":12,"__v":0},
{"imsi":"001010000000002","msisdn":[],"security":{"k":"` + k + `","op":"cdc202d5123e20f62b6d676ac72cb318","opc":null,"amf":"8000","sqn":32},
 "ambr":{"downlink":{"value":1,"unit":3},"uplink":{"value":1,"unit":3}},
 "slice":[{"sst":1,"session":[{"name":"internet","type":3,"qos":{"index":9,"arp":{"priority_level":8,"pre_emption_capability":1,"pre_emption_vulnerability":1}},
    "ambr":{"downlink":{"value":1,"unit":3},"uplink":{"value":1,"unit":3}}}]}],
 "subscriber_status":1,"operator_determined_barring":1,"network_access_mode":0}
]`
	docs, err := migrate.ReadMongoExport(strings.NewReader(export))
	if err != nil || len(docs) != 2 {
		t.Fatalf("export = %d docs, %v", len(docs), err)
	}
	s := startHSS(t)
	plan, _ := vcimport.BuildPlan("o5gs", "Open5GS lab", "001", "01", "", []string{"001010000000001", "001010000000002"}, nil)
	plan.FiveG, plan.Services.FiveG = true, true
	key, _ := s.BackupKey()
	var buf bytes.Buffer
	w, _ := backup.NewWriter(&buf, key, backup.Header{Source: "open5gs"})
	if _, err := migrate.Open5GS(ctx, docs, plan, w); err != nil {
		t.Fatal(err)
	}
	tr, err := w.Close()
	if err != nil {
		t.Fatal(err)
	}
	if tr.Counts["subscriber"] != 2 || tr.Counts["secret"] != 2 || tr.Counts["apn_profile"] != 2 || tr.Counts["charging_rule"] != 1 {
		t.Fatalf("counts = %v", tr.Counts)
	}
	restoreBundle(t, s, &buf, key)
	sub, err := s.Core.Store.Subscriber(ctx, "001010000000001")
	if err != nil {
		t.Fatal(err)
	}
	if sub.MSISDN != "447700900321" || len(sub.AMSISDNs) != 1 || sub.EPS.AMBRDL != 1_000_000_000 || sub.EPS.AMBRUL != 500_000_000 ||
		sub.EPS.StaticIPs["o5gs-internet"] != "10.45.0.10" || sub.EPS.NetworkAccessMode != "packet_only" || sub.EPS.PeriodicTAUTimer != 720 ||
		len(sub.FiveG.NSSAI) != 2 || sub.FiveG.NSSAI[1].SD != "000001" || !sub.FiveG.Enabled {
		t.Fatalf("subscriber = %+v", sub)
	}
	ims, err := store.Get[model.APNProfile](ctx, s.Core.Store, "o5gs-ims")
	if err != nil || ims.QCI != 5 || ims.AMBRDL != 3_850_000 || len(ims.ChargingRules) != 1 {
		t.Fatalf("IMS APN = %+v %v", ims, err)
	}
	rule, _ := store.Get[model.ChargingRule](ctx, s.Core.Store, ims.ChargingRules[0])
	if rule.QCI != 1 || rule.GBRDL != 64_000 || len(rule.Flows) != 1 || rule.Flows[0].Direction != "uplink" {
		t.Fatalf("PCC rule = %+v", rule)
	}
	sub2, _ := s.Core.Store.Subscriber(ctx, "001010000000002")
	if !sub2.Barring.AllPacket || sub2.EPS.NetworkAccessMode != "packet_and_circuit" {
		t.Fatalf("barred subscriber = %+v", sub2)
	}
	if sec, _ := s.Core.Store.GetSecrets(ctx, "001010000000002"); !bytes.Equal(sec.OP, testOPc) {
		t.Fatal("OPc not derived from OP")
	}
	if sqn, _ := s.Core.Store.GetSQN(ctx, "001010000000001"); sqn != 4096 {
		t.Fatalf("SQN = %d", sqn)
	}
	var want, got backup.KeyDigest
	want.Add("001010000000001", testK, testOPc)
	want.Add("001010000000002", testK, testOPc)
	for _, imsi := range []string{"001010000000001", "001010000000002"} {
		sec, _ := s.Core.Store.GetSecrets(ctx, imsi)
		got.Add(imsi, sec.K, sec.OP)
	}
	if want.Sum() != got.Sum() || tr.KeyDigest != want.Sum() {
		t.Fatal("key digest changed in the migration")
	}
	_ = auth.DefaultTuakParams
}
