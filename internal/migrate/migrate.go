// Package migrate moves subscribers from other open-source HSS and HLR
// implementations into Hyperion backup bundles: osmo-hlr (hlr.db) and
// Open5GS (the MongoDB subscribers collection, from mongoexport). Keys and
// sequence numbers carry over, so SIMs keep working without re-provisioning.
// The sources are only read.
package migrate

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/auth"
	"lodestarnetworks.co.uk/hyperion/internal/backup"
	"lodestarnetworks.co.uk/hyperion/internal/model"
	"lodestarnetworks.co.uk/hyperion/internal/s6a"
	"lodestarnetworks.co.uk/hyperion/internal/store"
	"lodestarnetworks.co.uk/hyperion/internal/vcimport"
)

type bundle struct {
	w    *backup.Writer
	rep  *vcimport.Report
	meta model.Meta
}

func newBundle(w *backup.Writer) *bundle {
	now := time.Now().UTC()
	return &bundle{w: w, rep: &vcimport.Report{Counts: map[string]int{}}, meta: model.Meta{CreatedAt: now, UpdatedAt: now}}
}

func (b *bundle) warn(f string, a ...any) {
	b.rep.Warnings = append(b.rep.Warnings, fmt.Sprintf(f, a...))
}

func (b *bundle) put(d model.Doc) error {
	body, err := json.Marshal(d)
	if err != nil {
		return err
	}
	b.rep.Counts[d.DocKind()]++
	return b.w.Doc(d.DocKind(), d.DocID(), body)
}

func (b *bundle) secret(member string, sec *model.Secrets) error {
	b.rep.Counts["secret"]++
	return b.w.Secret(member, sec)
}

// member writes the plan's member with number ranges covering the
// imported MSISDNs.
func (b *bundle) member(plan vcimport.Plan, msisdns map[string]bool, source string) error {
	blocks := map[string]bool{}
	for n := range msisdns {
		if len(n) > 4 {
			blocks[n[:len(n)-3]] = true
		}
	}
	var keys []string
	for k := range blocks {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var ranges []model.NumberRange
	for _, k := range keys {
		ranges = append(ranges, model.NumberRange{Start: k + "000", End: k + "999", Service: "mobile", Label: "Imported from " + source})
	}
	return b.put(&model.Member{ID: plan.MemberID, Name: plan.MemberName, Status: "active", PLMNs: []model.PLMN{{MCC: plan.MCC, MNC: plan.MNC}},
		Realm: plan.Realm, IMSDomain: plan.IMSDomain, Services: plan.Services, NumberRanges: ranges,
		Notes: "Imported from " + source, Meta: b.meta})
}

func decodeKey(name, v string, sizes ...int) ([]byte, error) {
	b, err := hex.DecodeString(strings.TrimSpace(v))
	if err == nil {
		for _, n := range sizes {
			if len(b) == n {
				return b, nil
			}
		}
	}
	return nil, fmt.Errorf("%s is not %v bytes of hex", name, sizes)
}

// --- osmo-hlr ------------------------------------------------------------------------

// OsmoOptions tunes an osmo-hlr import.
type OsmoOptions struct {
	APN     string // APN profile for subscribers with PS access (default internet)
	IndBits uint   // Hyperion's IND bits (auth.ind_bits), for SQN conversion
}

type sqlRow map[string]any

func (r sqlRow) str(k string) string {
	switch v := r[k].(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(v)
	case []byte:
		return strings.TrimSpace(string(v))
	default:
		return fmt.Sprint(v)
	}
}

func (r sqlRow) i64(k string) int64 {
	switch v := r[k].(type) {
	case int64:
		return v
	case float64:
		return int64(v)
	case bool:
		if v {
			return 1
		}
		return 0
	}
	n, _ := strconv.ParseInt(r.str(k), 10, 64)
	return n
}

func rows(ctx context.Context, tx *sql.Tx, table string, fn func(sqlRow) error) error {
	rs, err := tx.QueryContext(ctx, "SELECT * FROM "+table)
	if err != nil {
		if strings.Contains(err.Error(), "no such table") {
			return nil
		}
		return fmt.Errorf("%s: %w", table, err)
	}
	defer rs.Close()
	cols, _ := rs.Columns()
	vals, ptrs := make([]any, len(cols)), make([]any, len(cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	for rs.Next() {
		if err := rs.Scan(ptrs...); err != nil {
			return err
		}
		r := sqlRow{}
		for i, c := range cols {
			r[strings.ToLower(c)] = vals[i]
		}
		if err := fn(r); err != nil {
			return err
		}
	}
	return rs.Err()
}

// osmo-hlr algorithm ids (libosmocore enum osmo_auth_algo).
var osmoAlgos = map[int64]string{1: "COMP128v1", 2: "COMP128v2", 3: "COMP128v3", 4: "XOR-3G", 5: "MILENAGE", 6: "XOR-2G", 7: "TUAK"}

// OsmoHLR reads an osmo-hlr SQLite database (subscriber, auc_2g, auc_3g,
// subscriber_multi_msisdn and subscriber_apn) into a bundle.
func OsmoHLR(ctx context.Context, db *sql.DB, plan vcimport.Plan, o OsmoOptions, w *backup.Writer) (*vcimport.Report, error) {
	if o.APN == "" {
		o.APN = "internet"
	}
	if o.IndBits == 0 {
		o.IndBits = 5
	}
	b := newBundle(w)
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // read-only

	auc3 := map[int64]sqlRow{}
	auc2 := map[int64]sqlRow{}
	extra := map[int64][]string{}
	apns := map[int64][]string{}
	if err := rows(ctx, tx, "auc_3g", func(r sqlRow) error { auc3[r.i64("subscriber_id")] = r; return nil }); err != nil {
		return nil, err
	}
	if err := rows(ctx, tx, "auc_2g", func(r sqlRow) error { auc2[r.i64("subscriber_id")] = r; return nil }); err != nil {
		return nil, err
	}
	if err := rows(ctx, tx, "subscriber_multi_msisdn", func(r sqlRow) error {
		extra[r.i64("subscriber_id")] = append(extra[r.i64("subscriber_id")], r.str("msisdn"))
		return nil
	}); err != nil {
		return nil, err
	}
	if err := rows(ctx, tx, "subscriber_apn", func(r sqlRow) error {
		apns[r.i64("subscriber_id")] = append(apns[r.i64("subscriber_id")], r.str("apn"))
		return nil
	}); err != nil {
		return nil, err
	}

	profiles := map[string]string{} // APN name -> profile id
	profile := func(name string) (string, error) {
		name = strings.ToLower(name)
		if id, ok := profiles[name]; ok {
			return id, nil
		}
		id := plan.MemberID + "-" + slug(name)
		p := &model.APNProfile{ID: id, MemberID: plan.MemberID, APN: name, ContextID: uint32(len(profiles) + 1), PDNType: "ipv4",
			QCI: 9, ARPPriority: 8, PreemptionVulnerability: true, AMBRUL: 50_000_000, AMBRDL: 150_000_000,
			Description: "Imported from osmo-hlr", Meta: b.meta}
		if name == "*" {
			p.APN = "*"
		}
		profiles[name] = id
		return id, b.put(p)
	}

	msisdns := map[string]bool{}
	var subs []*model.Subscriber
	err = rows(ctx, tx, "subscriber", func(r sqlRow) error {
		id, imsi := r.i64("id"), r.str("imsi")
		if imsi == "" {
			return nil
		}
		sub := &model.Subscriber{IMSI: imsi, MemberID: plan.MemberID, MSISDN: r.str("msisdn"), Status: "active",
			Label: "Imported from osmo-hlr", SMS: model.SMSProfile{Enabled: true}, Meta: b.meta,
			Roaming: model.RoamingProfile{Allowed: true}}
		for _, m := range extra[id] {
			if m != "" && m != sub.MSISDN {
				sub.AMSISDNs = append(sub.AMSISDNs, m)
			}
		}
		for _, m := range append([]string{sub.MSISDN}, sub.AMSISDNs...) {
			if m != "" {
				msisdns[m] = true
			}
		}
		namCS, namPS := r.i64("nam_cs") != 0, r.i64("nam_ps") != 0
		if r["nam_cs"] == nil {
			namCS = true
		}
		if r["nam_ps"] == nil {
			namPS = true
		}
		sub.EPS.NetworkAccessMode = "packet_only"
		if namCS {
			sub.EPS.NetworkAccessMode = "packet_and_circuit"
		}
		sub.EPS.Enabled = namPS
		names := apns[id]
		if len(names) == 0 {
			names = []string{o.APN}
		}
		for _, n := range names {
			pid, err := profile(n)
			if err != nil {
				return err
			}
			sub.EPS.APNs = append(sub.EPS.APNs, pid)
		}
		sub.EPS.DefaultAPN = sub.EPS.APNs[0]
		sub.EPS.AMBRUL, sub.EPS.AMBRDL = 50_000_000, 150_000_000
		if t := r.i64("periodic_rau_tau_tmr"); t > 0 {
			sub.EPS.PeriodicTAUTimer = uint32(t)
		}
		if a, ok := auc3[id]; ok {
			sec, alg, err := osmoKeys(a)
			if err != nil {
				b.warn("%s: %v; imported without keys", imsi, err)
			} else {
				sec.IMSI = imsi
				sub.Auth = model.AuthProfile{Algorithm: alg, AMF: "8000", OPType: "opc", KeySet: true}
				if alg == "tuak" {
					p := auth.DefaultTuakParams
					sub.Auth.Tuak = &p
					b.warn("%s: TUAK keys imported with default parameters; check RES, MAC and key lengths", imsi)
				}
				if err := b.secret(plan.MemberID, sec); err != nil {
					return err
				}
				bits := uint(a.i64("ind_bitlen"))
				if r := a["ind_bitlen"]; r == nil {
					bits = 5
				}
				if sqn := uint64(a.i64("sqn")); sqn > 0 {
					seq := sqn >> bits
					if err := b.w.SQN(imsi, seq<<o.IndBits); err != nil {
						return err
					}
					b.rep.Counts["sqn"]++
				}
			}
		} else if a, ok := auc2[id]; ok {
			b.warn("%s: 2G-only %s key; Hyperion authenticates USIMs (MILENAGE, TUAK, XOR), so this SIM was imported without keys",
				imsi, osmoAlgos[a.i64("algo_id_2g")])
		} else {
			b.warn("%s: no authentication data", imsi)
		}
		if imei := r.str("imei"); len(imei) >= 14 {
			_ = b.w.Sighting(store.IMEISighting{IMSI: imsi, IMEI: imei[:14], SV: "", Source: "osmo-hlr"})
		}
		subs = append(subs, sub)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := b.member(plan, msisdns, "osmo-hlr"); err != nil {
		return nil, err
	}
	for _, sub := range subs {
		if !sub.Auth.KeySet {
			sub.Auth = model.AuthProfile{Algorithm: "milenage", AMF: "8000", OPType: "opc"}
		}
		if err := b.put(sub); err != nil {
			return nil, err
		}
	}
	return b.rep, nil
}

func osmoKeys(a sqlRow) (*model.Secrets, string, error) {
	sec := &model.Secrets{}
	switch algo := a.i64("algo_id_3g"); algo {
	case 5:
		k, err := decodeKey("K", a.str("k"), 16)
		if err != nil {
			return nil, "", err
		}
		sec.K = k
		switch {
		case a.str("opc") != "":
			if sec.OP, err = decodeKey("OPc", a.str("opc"), 16); err != nil {
				return nil, "", err
			}
		case a.str("op") != "":
			op, err := decodeKey("OP", a.str("op"), 16)
			if err != nil {
				return nil, "", err
			}
			if sec.OP, err = auth.ComputeOPc(k, op); err != nil {
				return nil, "", err
			}
		default:
			return nil, "", fmt.Errorf("MILENAGE without OP or OPc")
		}
		return sec, "milenage", nil
	case 4:
		k, err := decodeKey("K", a.str("k"), 16)
		if err != nil {
			return nil, "", err
		}
		sec.K = k
		return sec, "xor", nil
	case 7:
		k, err := decodeKey("K", a.str("k"), 16, 32)
		if err != nil {
			return nil, "", err
		}
		topc, err := decodeKey("TOPc", a.str("opc"), 32)
		if err != nil {
			return nil, "", err
		}
		sec.K, sec.OP = k, topc
		return sec, "tuak", nil
	default:
		return nil, "", fmt.Errorf("3G algorithm %s is not supported", osmoAlgos[algo])
	}
}

// --- Open5GS ------------------------------------------------------------------------

// ReadMongoExport parses mongoexport output: a JSON array (--jsonArray)
// or one document per line, in relaxed or canonical extended JSON.
func ReadMongoExport(r io.Reader) ([]map[string]any, error) {
	br := bufio.NewReader(r)
	first, err := br.Peek(1)
	for err == nil && (first[0] == ' ' || first[0] == '\n' || first[0] == '\r' || first[0] == '\t') {
		_, _ = br.ReadByte()
		first, err = br.Peek(1)
	}
	if err != nil {
		if err == io.EOF {
			return nil, nil
		}
		return nil, err
	}
	dec := json.NewDecoder(br)
	dec.UseNumber()
	var out []map[string]any
	if first[0] == '[' {
		if err := dec.Decode(&out); err != nil {
			return nil, fmt.Errorf("mongoexport array: %w", err)
		}
		return out, nil
	}
	for {
		var doc map[string]any
		if err := dec.Decode(&doc); err == io.EOF {
			return out, nil
		} else if err != nil {
			return nil, fmt.Errorf("mongoexport document %d: %w", len(out)+1, err)
		}
		out = append(out, doc)
	}
}

type jv struct{ v any }

func (j jv) get(path ...string) jv {
	cur := j.v
	for _, p := range path {
		m, ok := cur.(map[string]any)
		if !ok {
			return jv{}
		}
		cur = m[p]
	}
	return jv{cur}
}

func (j jv) str() string {
	switch v := j.v.(type) {
	case string:
		return v
	case json.Number:
		return v.String()
	case map[string]any:
		for _, k := range []string{"$numberLong", "$numberInt", "$numberDouble", "$oid"} {
			if s, ok := v[k].(string); ok {
				return s
			}
		}
	}
	return ""
}

func (j jv) num() int64 {
	if b, ok := j.v.(bool); ok {
		if b {
			return 1
		}
		return 0
	}
	n, err := strconv.ParseInt(j.str(), 10, 64)
	if err != nil {
		f, _ := strconv.ParseFloat(j.str(), 64)
		n = int64(f)
	}
	return n
}

func (j jv) list() []jv {
	l, _ := j.v.([]any)
	out := make([]jv, len(l))
	for i, x := range l {
		out[i] = jv{x}
	}
	return out
}

// bitrate converts an Open5GS {value, unit} pair (unit 0 bps to 4 Tbps).
func bitrate(j jv) uint64 {
	mult := []uint64{1, 1_000, 1_000_000, 1_000_000_000, 1_000_000_000_000}
	u := j.get("unit").num()
	if u < 0 || int(u) >= len(mult) {
		return 0
	}
	return uint64(j.get("value").num()) * mult[u]
}

var pduTypes = map[int64]string{1: "ipv4", 2: "ipv6", 3: "ipv4v6"}

// Open5GS converts Open5GS subscriber documents into a bundle. Each
// distinct session configuration (DNN, type, QoS, AMBR and PCC rules)
// becomes an APN profile, PCC rules become charging rules, slices become
// the 5G NSSAI and static UE addresses are kept per APN.
func Open5GS(ctx context.Context, docs []map[string]any, plan vcimport.Plan, w *backup.Writer) (*vcimport.Report, error) {
	b := newBundle(w)
	profiles := map[string]*model.APNProfile{} // signature -> profile
	ids := map[string]int{}                    // APN name -> profiles created
	rules := map[string]string{}               // rule signature -> id
	msisdns := map[string]bool{}
	var subs []*model.Subscriber
	var pending []model.Doc

	ruleFor := func(r jv) string {
		var flows []model.RuleFlow
		for _, f := range r.get("flow").list() {
			flows = append(flows, model.RuleFlow{Description: f.get("description").str(),
				Direction: map[int64]string{1: "downlink", 2: "uplink", 3: "bidirectional"}[f.get("direction").num()]})
		}
		q := r.get("qos")
		cr := &model.ChargingRule{MemberID: plan.MemberID, QCI: uint32(q.get("index").num()), ARPPriority: uint32(q.get("arp", "priority_level").num()),
			PreemptionCapability: q.get("arp", "pre_emption_capability").num() == 1, PreemptionVulnerability: q.get("arp", "pre_emption_vulnerability").num() == 1,
			MBRUL: bitrate(q.get("mbr", "uplink")), MBRDL: bitrate(q.get("mbr", "downlink")), GBRUL: bitrate(q.get("gbr", "uplink")),
			GBRDL: bitrate(q.get("gbr", "downlink")), Precedence: uint32(r.get("precedence").num()), Flows: flows, Meta: b.meta}
		sig, _ := json.Marshal(cr)
		if id, ok := rules[string(sig)]; ok {
			return id
		}
		cr.ID = fmt.Sprintf("%s-pcc-%d", plan.MemberID, len(rules)+1)
		cr.Name = cr.ID
		rules[string(sig)] = cr.ID
		pending = append(pending, cr)
		return cr.ID
	}

	for i, raw := range docs {
		doc := jv{raw}
		imsi := doc.get("imsi").str()
		if imsi == "" {
			b.warn("document %d has no imsi", i+1)
			continue
		}
		sub := &model.Subscriber{IMSI: imsi, MemberID: plan.MemberID, Status: "active", Label: "Imported from Open5GS", Meta: b.meta,
			SMS: model.SMSProfile{Enabled: true}, Roaming: model.RoamingProfile{Allowed: true}}
		for j, m := range doc.get("msisdn").list() {
			if s := strings.TrimPrefix(m.str(), "+"); s != "" {
				if j == 0 {
					sub.MSISDN = s
				} else {
					sub.AMSISDNs = append(sub.AMSISDNs, s)
				}
				msisdns[s] = true
			}
		}
		if s := doc.get("msisdn").str(); sub.MSISDN == "" && s != "" {
			sub.MSISDN = s
			msisdns[s] = true
		}
		sub.EPS = model.EPSProfile{Enabled: true, NetworkAccessMode: "packet_only",
			AMBRUL: bitrate(doc.get("ambr", "uplink")), AMBRDL: bitrate(doc.get("ambr", "downlink"))}
		if doc.get("network_access_mode").num() == 0 {
			sub.EPS.NetworkAccessMode = "packet_and_circuit"
		}
		if v := doc.get("access_restriction_data").num(); v > 0 {
			sub.EPS.AccessRestrictions = s6a.AccessRestrictionsFromBits(uint32(v))
		}
		if v := doc.get("subscribed_rau_tau_timer").num(); v > 0 {
			sub.EPS.PeriodicTAUTimer = uint32(v * 60)
		}
		if doc.get("subscriber_status").num() == 1 {
			odb := doc.get("operator_determined_barring").num()
			sub.Barring = model.Barring{AllPacket: odb&1 != 0, RoamerHPLMNAP: odb&2 != 0, RoamerVPLMNAP: odb&4 != 0,
				AllOutgoing: odb&8 != 0, International: odb&16 != 0}
		}
		for _, sl := range doc.get("slice").list() {
			sub.FiveG.NSSAI = append(sub.FiveG.NSSAI, model.SNSSAI{SST: int(sl.get("sst").num()), SD: strings.ToLower(sl.get("sd").str())})
			for _, se := range sl.get("session").list() {
				name := strings.ToLower(se.get("name").str())
				if name == "" {
					continue
				}
				q := se.get("qos")
				p := &model.APNProfile{MemberID: plan.MemberID, APN: name, PDNType: pduTypes[se.get("type").num()],
					QCI: uint32(q.get("index").num()), ARPPriority: uint32(q.get("arp", "priority_level").num()),
					PreemptionCapability: q.get("arp", "pre_emption_capability").num() == 1, PreemptionVulnerability: q.get("arp", "pre_emption_vulnerability").num() == 1,
					AMBRUL: bitrate(se.get("ambr", "uplink")), AMBRDL: bitrate(se.get("ambr", "downlink")), Interworking5GS: plan.FiveG,
					Description: "Imported from Open5GS", Meta: b.meta}
				if p.PDNType == "" {
					p.PDNType = "ipv4v6"
				}
				for _, r := range se.get("pcc_rule").list() {
					p.ChargingRules = append(p.ChargingRules, ruleFor(r))
				}
				sig, _ := json.Marshal(p)
				prof, ok := profiles[string(sig)]
				if !ok {
					ids[name]++
					p.ID = plan.MemberID + "-" + slug(name)
					if ids[name] > 1 {
						p.ID += "-" + strconv.Itoa(ids[name])
					}
					p.ContextID = uint32(len(profiles) + 1)
					profiles[string(sig)] = p
					prof = p
					pending = append(pending, p)
				}
				if !containsStr(sub.EPS.APNs, prof.ID) {
					sub.EPS.APNs = append(sub.EPS.APNs, prof.ID)
				}
				ip := se.get("ue", "ipv4").str()
				if ip == "" {
					ip = se.get("ue", "ipv6").str()
				}
				if ip != "" {
					if sub.EPS.StaticIPs == nil {
						sub.EPS.StaticIPs = map[string]string{}
					}
					sub.EPS.StaticIPs[prof.ID] = ip
				}
			}
		}
		if len(sub.EPS.APNs) > 0 {
			sub.EPS.DefaultAPN = sub.EPS.APNs[0]
		} else {
			sub.EPS.Enabled = false
			b.warn("%s has no sessions; imported without data service", imsi)
		}
		sub.FiveG.Enabled = plan.FiveG && len(sub.FiveG.NSSAI) > 0
		sec := doc.get("security")
		k, kerr := decodeKey("K", sec.get("k").str(), 16)
		var opc []byte
		var oerr error
		switch {
		case sec.get("opc").str() != "":
			opc, oerr = decodeKey("OPc", sec.get("opc").str(), 16)
		case sec.get("op").str() != "" && kerr == nil:
			var op []byte
			if op, oerr = decodeKey("OP", sec.get("op").str(), 16); oerr == nil {
				opc, oerr = auth.ComputeOPc(k, op)
			}
		default:
			oerr = fmt.Errorf("no OP or OPc")
		}
		amf := strings.ToLower(sec.get("amf").str())
		if len(amf) != 4 {
			amf = "8000"
		}
		sub.Auth = model.AuthProfile{Algorithm: "milenage", AMF: amf, OPType: "opc"}
		if kerr != nil || oerr != nil {
			b.warn("%s: keys not imported (%v %v)", imsi, kerr, oerr)
		} else {
			sub.Auth.KeySet = true
			if err := b.secret(plan.MemberID, &model.Secrets{IMSI: imsi, K: k, OP: opc}); err != nil {
				return nil, err
			}
			if sqn := sec.get("sqn").num(); sqn > 0 {
				if err := b.w.SQN(imsi, uint64(sqn)); err != nil {
					return nil, err
				}
				b.rep.Counts["sqn"]++
			}
		}
		for _, iv := range append(doc.get("imeisv").list(), doc.get("imeisv")) {
			if s := iv.str(); len(s) >= 14 {
				_ = b.w.Sighting(store.IMEISighting{IMSI: imsi, IMEI: s[:14], SV: s[14:], Source: "open5gs"})
				break
			}
		}
		subs = append(subs, sub)
	}
	for _, d := range pending {
		if err := b.put(d); err != nil {
			return nil, err
		}
	}
	if err := b.member(plan, msisdns, "Open5GS"); err != nil {
		return nil, err
	}
	for _, sub := range subs {
		if err := b.put(sub); err != nil {
			return nil, err
		}
	}
	return b.rep, nil
}

func containsStr(l []string, v string) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

func slug(s string) string {
	var buf bytes.Buffer
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_':
			buf.WriteRune(r)
		default:
			buf.WriteByte('-')
		}
	}
	out := strings.Trim(buf.String(), "-.")
	if out == "" {
		return "x"
	}
	return out
}
