// Package vcimport migrates a VectorCore HSS database (the PyHSS-compatible
// schema) into a Hyperion backup bundle, so the HSS can be swapped without
// re-provisioning SIMs. It only reads the source, inside one read-only
// repeatable-read transaction, and maps every table that carries
// provisioning or serving state: subscribers and their USIM keys (Ki, OPc,
// AMF, SQN, ICCID and card secrets), unassigned SIMs, APNs, charging rules
// and TFTs, Milenage algorithm profiles, IMS subscribers with their iFC
// templates, EIR rules and IMSI and IMEI history, the TAC device database,
// roaming rules, serving MME/VLR/SGSN/AMF/SMF state, message waiting data
// and the operation log (without its change payloads, which can hold keys).
package vcimport

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/auth"
	"lodestarnetworks.co.uk/hyperion/internal/backup"
	"lodestarnetworks.co.uk/hyperion/internal/ims"
	"lodestarnetworks.co.uk/hyperion/internal/model"
	"lodestarnetworks.co.uk/hyperion/internal/s6a"
	"lodestarnetworks.co.uk/hyperion/internal/store"
)

// Subscriber attributes holding VectorCore row ids.
const (
	AttrSubscriberID    = "vectorcore.subscriber_id"
	AttrAUCID           = "vectorcore.auc_id"
	AttrIMSSubscriberID = "vectorcore.ims_subscriber_id"
	AttrIFCProfileID    = "vectorcore.ifc_profile_id"
)

// Plan describes the Hyperion member the VectorCore subscribers join.
type Plan struct {
	MemberID, MemberName string
	MCC, MNC             string // home PLMN; MNC as in the IMSIs (2 or 3 digits)
	Realm, IMSDomain     string
	Services             model.Services
	SCSCFPool            []string
	RoamingRules         []model.RoamingRule // from the VectorCore config
	GSUP                 bool                // VectorCore served GSUP, so serving_sgsn names a GSUP peer
	FiveG                bool
	NFInstanceID         string // kept so the NRF sees the same UDM
}

// Report summarises an import.
type Report struct {
	Counts       map[string]int `json:"counts"`
	BundleDigest string         `json:"bundle_key_digest"`
	SourceDigest string         `json:"source_key_digest,omitempty"` // computed by PostgreSQL itself
	Warnings     []string       `json:"warnings,omitempty"`
}

type row map[string]any

func (r row) str(k string) string {
	switch v := r[k].(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(v)
	case []byte:
		return strings.TrimSpace(string(v))
	case time.Time:
		return v.UTC().Format(time.RFC3339)
	default:
		return fmt.Sprint(v)
	}
}

func (r row) i64(k string) (int64, bool) {
	switch v := r[k].(type) {
	case int64:
		return v, true
	case int32:
		return int64(v), true
	case int:
		return int64(v), true
	case float64:
		return int64(v), true
	case bool:
		if v {
			return 1, true
		}
		return 0, true
	case string, []byte:
		n, err := strconv.ParseInt(r.str(k), 10, 64)
		return n, err == nil
	}
	return 0, false
}

func (r row) u64(k string) uint64 {
	n, _ := r.i64(k)
	if n < 0 {
		return 0
	}
	return uint64(n)
}

func (r row) boolean(k string) bool {
	switch v := r[k].(type) {
	case bool:
		return v
	case nil:
		return false
	}
	n, ok := r.i64(k)
	if ok {
		return n != 0
	}
	s := strings.ToLower(r.str(k))
	return s == "t" || s == "true" || s == "yes"
}

var timeLayouts = []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999-07:00", "2006-01-02 15:04:05.999999999-07", "2006-01-02 15:04:05.999999999", "2006-01-02T15:04:05"}

func (r row) tm(k string) *time.Time {
	switch v := r[k].(type) {
	case time.Time:
		t := v.UTC()
		return &t
	case nil:
		return nil
	}
	s := r.str(k)
	for _, l := range timeLayouts {
		if t, err := time.Parse(l, s); err == nil {
			t = t.UTC()
			return &t
		}
	}
	return nil
}

func ids(list string) []int64 {
	var out []int64
	for _, p := range strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ';' || r == ' ' }) {
		if n, err := strconv.ParseInt(p, 10, 64); err == nil {
			out = append(out, n)
		}
	}
	return out
}

// query reads a whole table as column maps; a missing table yields no rows
// so that older VectorCore schemas import too.
func query(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, table string, fn func(row) error) (bool, error) {
	rows, err := q.QueryContext(ctx, "SELECT * FROM "+table)
	if err != nil {
		if strings.Contains(err.Error(), "does not exist") || strings.Contains(err.Error(), "no such table") {
			return false, nil
		}
		return false, err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return false, err
	}
	vals := make([]any, len(cols))
	ptrs := make([]any, len(cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	for rows.Next() {
		if err := rows.Scan(ptrs...); err != nil {
			return false, err
		}
		r := make(row, len(cols))
		for i, c := range cols {
			r[strings.ToLower(c)] = vals[i]
		}
		if err := fn(r); err != nil {
			return false, err
		}
	}
	return true, rows.Err()
}

var reID = regexp.MustCompile(`[^a-z0-9._-]+`)

func slug(s string) string {
	s = strings.Trim(reID.ReplaceAllString(strings.ToLower(s), "-"), "-.")
	if s == "" {
		s = "x"
	}
	return s
}

var pdnTypes = map[int64]string{0: "ipv4", 1: "ipv6", 2: "ipv4v6", 3: "ipv4_or_ipv6"}

var eirStatus = map[int64]string{0: "whitelisted", 1: "blacklisted", 2: "greylisted"}

// EIRStatus maps a VectorCore match_response_code or no_match_response.
func EIRStatus(code int64) string {
	if s, ok := eirStatus[code]; ok {
		return s
	}
	return "whitelisted"
}

var simSecretCols = []string{"pin1", "pin2", "puk1", "puk2", "adm1", "kid", "psk", "des", "lpa", "misc1", "misc2", "misc3", "misc4"}

// Import reads the VectorCore database and writes the bundle records.
func Import(ctx context.Context, db *sql.DB, postgres bool, plan Plan, w *backup.Writer) (*Report, error) {
	rep := &Report{Counts: map[string]int{}}
	warn := func(f string, a ...any) { rep.Warnings = append(rep.Warnings, fmt.Sprintf(f, a...)) }
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: isolation(postgres)})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // read-only

	put := func(d model.Doc) error {
		body, err := json.Marshal(d)
		if err != nil {
			return err
		}
		rep.Counts[d.DocKind()]++
		return w.Doc(d.DocKind(), d.DocID(), body)
	}
	now := time.Now().UTC()
	meta := model.Meta{CreatedAt: now, UpdatedAt: now}

	// --- reference data ------------------------------------------------------------------
	algProfiles := map[int64]*auth.MilenageConstants{}
	if _, err := query(ctx, tx, "algorithm_profile", func(r row) error {
		id, _ := r.i64("algorithm_profile_id")
		mc := &auth.MilenageConstants{}
		for i := 0; i < 5; i++ {
			n := strconv.Itoa(i + 1)
			v, _ := r.i64("r" + n)
			mc.R[i] = int(v)
			mc.C[i] = strings.ToLower(r.str("c" + n))
		}
		if _, err := auth.NewMilenageWithConstants(make([]byte, 16), make([]byte, 16), true, mc); err != nil {
			warn("algorithm profile %d (%s) skipped: %v", id, r.str("profile_name"), err)
			return nil
		}
		algProfiles[id] = mc
		return nil
	}); err != nil {
		return nil, fmt.Errorf("algorithm_profile: %w", err)
	}

	tfts := map[int64][]model.RuleFlow{}
	if _, err := query(ctx, tx, "tft", func(r row) error {
		g, _ := r.i64("tft_group_id")
		dir, _ := r.i64("direction")
		tfts[g] = append(tfts[g], model.RuleFlow{Description: r.str("tft_string"),
			Direction: map[int64]string{1: "downlink", 2: "uplink", 3: "bidirectional"}[dir]})
		return nil
	}); err != nil {
		return nil, fmt.Errorf("tft: %w", err)
	}
	ruleIDs := map[int64]string{}
	ruleNames := map[string]string{}
	if _, err := query(ctx, tx, "charging_rule", func(r row) error {
		id, _ := r.i64("charging_rule_id")
		g, _ := r.i64("tft_group_id")
		qci, _ := r.i64("qci")
		arp, _ := r.i64("arp_priority")
		prec, _ := r.i64("precedence")
		rg, _ := r.i64("rating_group")
		cr := &model.ChargingRule{ID: plan.MemberID + "-rule-" + strconv.FormatInt(id, 10), MemberID: plan.MemberID, Name: r.str("rule_name"),
			QCI: uint32(qci), ARPPriority: uint32(arp), PreemptionCapability: r.boolean("arp_preemption_capability"),
			PreemptionVulnerability: r.boolean("arp_preemption_vulnerability"), MBRUL: r.u64("mbr_ul"), MBRDL: r.u64("mbr_dl"),
			GBRUL: r.u64("gbr_ul"), GBRDL: r.u64("gbr_dl"), Precedence: uint32(prec), RatingGroup: uint32(rg), Flows: tfts[g], Meta: meta}
		ruleIDs[id] = cr.ID
		ruleNames[cr.ID] = cr.Name
		return put(cr)
	}); err != nil {
		return nil, fmt.Errorf("charging_rule: %w", err)
	}

	apnIDs := map[int64]string{}
	apnRules := map[int64][]string{}
	if _, err := query(ctx, tx, "apn", func(r row) error {
		id, _ := r.i64("apn_id")
		ipv, _ := r.i64("ip_version")
		qci, _ := r.i64("qci")
		arp, _ := r.i64("arp_priority")
		p := &model.APNProfile{ID: plan.MemberID + "-" + slug(r.str("apn")), MemberID: plan.MemberID, APN: r.str("apn"),
			ContextID: uint32(id), PDNType: pdnTypes[ipv], QCI: uint32(qci), ARPPriority: uint32(arp),
			PreemptionCapability: r.boolean("arp_preemption_capability"), PreemptionVulnerability: r.boolean("arp_preemption_vulnerability"),
			AMBRUL: r.u64("apn_ambr_ul"), AMBRDL: r.u64("apn_ambr_dl"), ChargingCharacteristics: r.str("charging_characteristics"),
			PGWAddress: r.str("pgw_address"), NBIoT: r.boolean("nbiot"), SCEFID: r.str("nidd_scef_id"), SCEFRealm: r.str("nidd_scef_realm"),
			Interworking5GS: plan.FiveG, Description: "Imported from VectorCore apn " + strconv.FormatInt(id, 10), Meta: meta}
		if p.PDNType == "" {
			p.PDNType = "ipv4"
		}
		if p.SCEFID != "" {
			p.PDNType = "non_ip"
		}
		for col, dst := range map[string]**uint32{"nidd_mechanism": &p.NIDDMechanism, "nidd_rds": &p.RDSIndicator, "nidd_preferred_data_mode": &p.PreferredDataMode} {
			if v, ok := r.i64(col); ok && r[col] != nil {
				u := uint32(v)
				*dst = &u
			}
		}
		if p.PGWAddress != "" {
			p.PGWAllocation = "static"
		}
		for _, rid := range ids(r.str("charging_rule_list")) {
			if cid, ok := ruleIDs[rid]; ok {
				p.ChargingRules = append(p.ChargingRules, cid)
			} else {
				warn("apn %s references missing charging rule %d", p.APN, rid)
			}
		}
		apnIDs[id] = p.ID
		apnRules[id] = p.ChargingRules
		return put(p)
	}); err != nil {
		return nil, fmt.Errorf("apn: %w", err)
	}

	ifcs := map[int64]row{}
	if _, err := query(ctx, tx, "ifc_profile", func(r row) error {
		id, _ := r.i64("ifc_profile_id")
		ifcs[id] = r
		return nil
	}); err != nil {
		return nil, fmt.Errorf("ifc_profile: %w", err)
	}
	usedIFC := map[int64]bool{}

	// --- subscriber side tables -----------------------------------------------------------
	attrs := map[int64]map[string]string{}
	if _, err := query(ctx, tx, "subscriber_attributes", func(r row) error {
		sid, _ := r.i64("subscriber_id")
		if attrs[sid] == nil {
			attrs[sid] = map[string]string{}
		}
		attrs[sid][r.str("key")] = r.str("value")
		return nil
	}); err != nil {
		return nil, fmt.Errorf("subscriber_attributes: %w", err)
	}
	routing := map[int64]map[string]string{}
	if _, err := query(ctx, tx, "subscriber_routing", func(r row) error {
		sid, _ := r.i64("subscriber_id")
		aid, _ := r.i64("apn_id")
		if apnIDs[aid] == "" || r.str("ip_address") == "" {
			return nil
		}
		if routing[sid] == nil {
			routing[sid] = map[string]string{}
		}
		routing[sid][apnIDs[aid]] = r.str("ip_address")
		return nil
	}); err != nil {
		return nil, fmt.Errorf("subscriber_routing: %w", err)
	}
	imsRows := map[string]row{}
	if _, err := query(ctx, tx, "ims_subscriber", func(r row) error {
		imsRows[r.str("imsi")] = r
		return nil
	}); err != nil {
		return nil, fmt.Errorf("ims_subscriber: %w", err)
	}
	mwd := map[string][]model.MWDEntry{}
	if _, err := query(ctx, tx, "message_waiting_data", func(r row) error {
		mwd[r.str("imsi")] = append(mwd[r.str("imsi")], model.MWDEntry{SCAddress: r.str("sc_address"), Host: r.str("sc_origin_host"), Realm: r.str("sc_origin_realm")})
		return nil
	}); err != nil {
		return nil, fmt.Errorf("message_waiting_data: %w", err)
	}
	activeAPNs := map[int64][]model.ActiveAPN{}
	var servingRows []row // Gx sessions open on VectorCore's PCRF
	if _, err := query(ctx, tx, "serving_apn", func(r row) error {
		sid, _ := r.i64("subscriber_id")
		aid, _ := r.i64("apn")
		activeAPNs[sid] = append(activeAPNs[sid], model.ActiveAPN{ContextID: uint32(aid), APN: r.str("apn_name"),
			PGWHost: pgwIdentity(r.str("serving_pgw"), r.str("pcrf_session_id")), PGWRealm: r.str("serving_pgw_realm")})
		if r.str("pcrf_session_id") != "" {
			servingRows = append(servingRows, r)
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("serving_apn: %w", err)
	}
	pdus := map[string][]model.SMFReg{}
	if _, err := query(ctx, tx, "serving_pdu_session", func(r row) error {
		id, _ := r.i64("pdu_session_id")
		reg := model.SMFReg{PDUSessionID: int(id), DNN: r.str("dnn"), SMFInstanceID: r.str("smf_instance_id"), PLMN: r.str("plmn_id"), At: r.tm("timestamp")}
		var n model.SNSSAI
		if json.Unmarshal([]byte(r.str("snssai")), &n) == nil && n.SST != 0 {
			reg.SNSSAI = &n
		}
		pdus[r.str("imsi")] = append(pdus[r.str("imsi")], reg)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("serving_pdu_session: %w", err)
	}

	// --- USIMs ---------------------------------------------------------------------------
	aucs := map[int64]row{}
	if _, err := query(ctx, tx, "auc", func(r row) error {
		id, _ := r.i64("auc_id")
		aucs[id] = r
		return nil
	}); err != nil {
		return nil, fmt.Errorf("auc: %w", err)
	}
	assigned := map[int64]bool{}
	secretFor := func(imsi string, a row) (*model.Secrets, error) {
		k, err := hex.DecodeString(a.str("ki"))
		if err != nil || len(k) != 16 && len(k) != 32 {
			return nil, fmt.Errorf("Ki is not 16 or 32 bytes of hex")
		}
		opc, err := hex.DecodeString(a.str("opc"))
		if err != nil || len(opc) != 16 && len(opc) != 32 {
			return nil, fmt.Errorf("OPc is not 16 or 32 bytes of hex")
		}
		sec := &model.Secrets{IMSI: imsi, K: k, OP: opc}
		for _, c := range simSecretCols {
			if v := a.str(c); v != "" {
				if sec.SIM == nil {
					sec.SIM = map[string]string{}
				}
				sec.SIM[c] = v
			}
		}
		return sec, nil
	}
	algorithm := func(a row) string {
		switch strings.ToLower(a.str("algo")) {
		case "", "3", "milenage":
			return "milenage"
		case "tuak":
			return "tuak"
		}
		return "milenage"
	}
	simCard := func(imsi string, a row) *model.SIMCard {
		return &model.SIMCard{IMSI: imsi, ICCID: a.str("iccid"), MemberID: plan.MemberID, Vendor: a.str("sim_vendor"), Batch: a.str("batch_name"),
			ESIM: a.boolean("esim"), Algorithm: algorithm(a), AMF: strings.ToLower(a.str("amf")), OPType: "opc", Meta: meta}
	}
	emitKeys := func(imsi string, a row) error {
		sec, err := secretFor(imsi, a)
		if err != nil {
			return err
		}
		if err := w.Secret(plan.MemberID, sec); err != nil {
			return err
		}
		rep.Counts["secret"]++
		if sqn, ok := a.i64("sqn"); ok && sqn > 0 {
			if err := w.SQN(imsi, uint64(sqn)); err != nil {
				return err
			}
			rep.Counts["sqn"]++
		}
		return nil
	}

	var subs []row
	subsByID := map[int64]*model.Subscriber{}
	if _, err := query(ctx, tx, "subscriber", func(r row) error {
		subs = append(subs, r)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("subscriber: %w", err)
	}
	sort.Slice(subs, func(i, j int) bool { return subs[i].str("imsi") < subs[j].str("imsi") })
	msisdns := map[string]bool{}
	for _, r := range subs {
		sid, _ := r.i64("subscriber_id")
		imsi := r.str("imsi")
		aid, _ := r.i64("auc_id")
		a, ok := aucs[aid]
		if !ok {
			warn("subscriber %s has no auc row %d and was imported without keys", imsi, aid)
		}
		assigned[aid] = ok
		if ok && a.str("imsi") != "" && a.str("imsi") != imsi {
			warn("subscriber %s uses auc %d provisioned for IMSI %s", imsi, aid, a.str("imsi"))
		}
		status := "active"
		if !r.boolean("enabled") {
			status = "suspended"
		}
		nam := "packet_and_circuit"
		if n, _ := r.i64("nam"); n == 2 {
			nam = "packet_only"
		}
		sub := &model.Subscriber{IMSI: imsi, MemberID: plan.MemberID, MSISDN: strings.TrimPrefix(r.str("msisdn"), "+"), Status: status,
			Label: "Imported from VectorCore", Attributes: attrs[sid],
			EPS: model.EPSProfile{Enabled: true, NetworkAccessMode: nam, AMBRUL: r.u64("ue_ambr_ul"), AMBRDL: r.u64("ue_ambr_dl"),
				StaticIPs: routing[sid], Interworking5GS: plan.FiveG},
			SMS: model.SMSProfile{Enabled: plan.Services.SMS}, NonEPC: plan.Services.NonEPC,
			Roaming: model.RoamingProfile{Allowed: r.boolean("roaming_enabled")}, Meta: meta}
		if sub.MSISDN != "" {
			msisdns[sub.MSISDN] = true
		}
		// VectorCore's row ids, so the compatible native API (and every
		// integration keyed on them) sees the same identities after cutover.
		if sub.Attributes == nil {
			sub.Attributes = map[string]string{}
		}
		if sid > 0 {
			sub.Attributes[AttrSubscriberID] = strconv.FormatInt(sid, 10)
		}
		if aid > 0 && ok {
			sub.Attributes[AttrAUCID] = strconv.FormatInt(aid, 10)
		}
		if t, ok := r.i64("subscribed_rau_tau_timer"); ok && t > 0 {
			sub.EPS.PeriodicTAUTimer = uint32(t)
		}
		if ard, ok := r.i64("access_restriction_data"); ok && ard > 0 {
			sub.EPS.AccessRestrictions = s6a.AccessRestrictionsFromBits(uint32(ard))
		}
		for _, id := range ids(r.str("apn_list")) {
			if p := apnIDs[id]; p != "" {
				sub.EPS.APNs = append(sub.EPS.APNs, p)
			} else {
				warn("subscriber %s references missing apn %d", imsi, id)
			}
		}
		if d, _ := r.i64("default_apn"); apnIDs[d] != "" {
			sub.EPS.DefaultAPN = apnIDs[d]
			if len(sub.EPS.APNs) > 0 && sub.EPS.APNs[0] != apnIDs[d] { // keep the default first
				rest := []string{apnIDs[d]}
				for _, p := range sub.EPS.APNs {
					if p != apnIDs[d] {
						rest = append(rest, p)
					}
				}
				sub.EPS.APNs = rest
			}
		} else if len(sub.EPS.APNs) > 0 {
			sub.EPS.DefaultAPN = sub.EPS.APNs[0]
		}
		if plan.FiveG {
			sub.FiveG.Enabled = true
			var nssai []model.SNSSAI
			if json.Unmarshal([]byte(r.str("nssai")), &nssai) == nil {
				sub.FiveG.NSSAI = nssai
			}
		}
		if ok {
			sub.ICCID = a.str("iccid")
			sub.Auth = model.AuthProfile{Algorithm: algorithm(a), AMF: strings.ToLower(a.str("amf")), OPType: "opc", KeySet: true}
			if sub.Auth.AMF == "" {
				sub.Auth.AMF = "8000"
			}
			if pid, ok := a.i64("algorithm_profile_id"); ok && a["algorithm_profile_id"] != nil {
				if mc := algProfiles[pid]; mc != nil {
					sub.Auth.Milenage = mc
				} else {
					warn("subscriber %s references missing algorithm profile %d; default constants used", imsi, pid)
				}
			}
		} else {
			sub.Auth = model.AuthProfile{Algorithm: "milenage", AMF: "8000", OPType: "opc"}
		}
		// IMS: the VectorCore template defines the identities; index them for Cx and Sh.
		var imsState *model.IMSState
		if ir, ok := imsRows[imsi]; ok {
			sub.IMS = model.IMSProfile{Enabled: true, IMPI: imsi + "@" + plan.IMSDomain, AuthSchemes: []string{"Digest-AKAv1-MD5"}}
			if iid, ok := ir.i64("ims_subscriber_id"); ok && iid > 0 {
				sub.Attributes[AttrIMSSubscriberID] = strconv.FormatInt(iid, 10)
			}
			if pid, ok := ir.i64("ifc_profile_id"); ok && pid > 0 && ir["ifc_profile_id"] != nil {
				sub.Attributes[AttrIFCProfileID] = strconv.FormatInt(pid, 10)
			}
			if pid, ok := ir.i64("ifc_profile_id"); ok && ifcs[pid] != nil {
				usedIFC[pid] = true
				sub.IMS.ServiceProfileID = plan.MemberID + "-ifc-" + strconv.FormatInt(pid, 10)
				if impus, err := ims.TemplateIdentities(ifcs[pid].str("xml_data"), sub); err == nil {
					sub.IMS.IMPUs = impus
				} else {
					warn("iFC profile %d for %s does not render: %v", pid, imsi, err)
				}
			}
			if len(sub.IMS.IMPUs) == 0 {
				sub.IMS.IMPUs = []model.IMPU{{URI: "sip:" + imsi + "@" + plan.IMSDomain, ImplicitSet: 1, Barred: true}}
				if sub.MSISDN != "" {
					sub.IMS.IMPUs = append(sub.IMS.IMPUs, model.IMPU{URI: "sip:+" + sub.MSISDN + "@" + plan.IMSDomain, ImplicitSet: 1},
						model.IMPU{URI: "tel:+" + sub.MSISDN, ImplicitSet: 1})
				}
			}
			for _, n := range strings.FieldsFunc(ir.str("msisdn_list"), func(r rune) bool { return r == ',' || r == ';' || r == ' ' }) {
				if n = strings.TrimPrefix(strings.TrimSpace(n), "+"); n != "" && n != sub.MSISDN && !contains(sub.AMSISDNs, n) {
					sub.AMSISDNs = append(sub.AMSISDNs, n)
					msisdns[n] = true
				}
			}
			if sc := ir.str("scscf"); sc != "" {
				imsState = &model.IMSState{IMSI: imsi, MemberID: plan.MemberID, SCSCFName: sc, SCSCFRealm: ir.str("scscf_realm"),
					RegisteredAt: ir.tm("scscf_timestamp"), Registrations: map[string]string{}, Meta: meta}
				for _, u := range sub.IMS.IMPUs {
					imsState.Registrations[u.URI] = "registered"
				}
			}
		}
		subsByID[sid] = sub
		if err := put(sub); err != nil {
			return nil, err
		}
		if ok {
			if err := emitKeys(imsi, a); err != nil {
				return nil, fmt.Errorf("keys of %s: %w", imsi, err)
			}
			if a.str("iccid") != "" || a.str("batch_name") != "" || a.boolean("esim") {
				if err := put(simCard(imsi, a)); err != nil {
					return nil, err
				}
			}
		}
		if imsState != nil {
			if err := put(imsState); err != nil {
				return nil, err
			}
		}
		// Serving state, so HSS-initiated procedures reach the right nodes after cutover.
		st := &model.EPSState{IMSI: imsi, MemberID: plan.MemberID, MMEHost: r.str("serving_mme"), MMERealm: r.str("serving_mme_realm"),
			MMEUpdatedAt: r.tm("serving_mme_timestamp"), MMENumberForMTSMS: r.str("mme_number_for_mt_sms"), SMSInMME: r.boolean("mme_registered_for_sms"),
			VLRName: r.str("serving_vlr"), MWD: mwd[imsi], ActiveAPNs: activeAPNs[sid], SMFRegistrations: pdus[imsi],
			AMFInstanceID: r.str("serving_amf_instance_id"), AMFUpdatedAt: r.tm("serving_amf_timestamp"), Meta: meta}
		if st.VLRName == "" {
			st.VLRName = r.str("serving_msc")
		}
		if st.VLRName != "" {
			st.VLRUpdatedAt = r.tm("serving_vlr_timestamp")
		}
		if sg := r.str("serving_sgsn"); sg != "" {
			if plan.GSUP {
				st.GSUPSGSN, st.GSUPSGSNUpdatedAt = sg, r.tm("serving_sgsn_timestamp")
			} else {
				st.SGSNHost, st.SGSNUpdatedAt = sg, r.tm("serving_sgsn_timestamp")
			}
		}
		if r.str("last_seen_eci") != "" || r.str("last_seen_tac") != "" {
			st.Location = &model.Location{ECGI: r.str("last_seen_eci"), ENodeBID: r.str("last_seen_enodeb_id"), CellID: r.str("last_seen_cell_id"),
				TAC: r.str("last_seen_tac"), MCC: r.str("last_seen_mcc"), MNC: r.str("last_seen_mnc"), At: r.tm("last_location_update_timestamp")}
		}
		if st.MMEHost != "" || st.VLRName != "" || st.GSUPSGSN != "" || st.SGSNHost != "" || st.AMFInstanceID != "" || st.Location != nil ||
			len(st.MWD) > 0 || len(st.ActiveAPNs) > 0 || len(st.SMFRegistrations) > 0 {
			if err := put(st); err != nil {
				return nil, err
			}
		}
	}

	// Cards without a subscriber become SIM inventory, keys included.
	var spare []int64
	for id := range aucs {
		if !assigned[id] {
			spare = append(spare, id)
		}
	}
	sort.Slice(spare, func(i, j int) bool { return spare[i] < spare[j] })
	for _, id := range spare {
		a := aucs[id]
		imsi := a.str("imsi")
		if imsi == "" {
			warn("auc %d has no IMSI and was skipped", id)
			continue
		}
		if err := put(simCard(imsi, a)); err != nil {
			return nil, err
		}
		if err := emitKeys(imsi, a); err != nil {
			return nil, fmt.Errorf("keys of spare SIM %s: %w", imsi, err)
		}
	}

	// IMS service profiles carry the VectorCore iFC templates verbatim.
	var profIDs []int64
	for id := range ifcs {
		profIDs = append(profIDs, id)
	}
	sort.Slice(profIDs, func(i, j int) bool { return profIDs[i] < profIDs[j] })
	for _, id := range profIDs {
		r := ifcs[id]
		p := &model.IMSServiceProfile{ID: plan.MemberID + "-ifc-" + strconv.FormatInt(id, 10), MemberID: plan.MemberID,
			Name: r.str("name"), XMLTemplate: r.str("xml_data"), Meta: meta}
		if p.Name == "" {
			p.Name = "VectorCore iFC profile " + strconv.FormatInt(id, 10)
		}
		if err := ims.WellFormed("<ServiceProfile>" + strings.NewReplacer("{imsi}", "0", "{msisdn}", "0", "{mcc}", "000", "{mnc}", "000").Replace(p.XMLTemplate) + "</ServiceProfile>"); err != nil {
			warn("iFC profile %d (%s) is not well-formed XML: %v", id, p.Name, err)
		}
		if !usedIFC[id] {
			warn("iFC profile %d (%s) is not used by any IMS subscriber", id, p.Name)
		}
		if err := put(p); err != nil {
			return nil, err
		}
	}

	// --- open Gx sessions ----------------------------------------------------------------------
	// Sessions the PGWs hold with VectorCore's PCRF carry over, so their
	// CCR-U/T and the P-CSCF's Rx requests for attached UEs keep working.
	for _, r := range servingRows {
		sid, _ := r.i64("subscriber_id")
		sub := subsByID[sid]
		if sub == nil {
			warn("Gx session %s belongs to no imported subscriber", r.str("pcrf_session_id"))
			continue
		}
		ps := &model.PolicySession{ID: r.str("pcrf_session_id"), IMSI: sub.IMSI, MSISDN: sub.MSISDN, MemberID: plan.MemberID,
			APN: r.str("apn_name"), PGWHost: pgwIdentity(r.str("serving_pgw"), r.str("pcrf_session_id")), PGWRealm: r.str("serving_pgw_realm"),
			LastUpdate: r.tm("serving_pgw_timestamp"), Meta: meta}
		if !isDiameterIdentity(ps.PGWHost) {
			warn("Gx session %s has no PGW Diameter identity; Hyperion cannot send it RAR", ps.ID)
		}
		if ip := net.ParseIP(r.str("ue_ip")); ip != nil {
			if ip.To4() != nil {
				ps.UEIPv4 = ip.String()
			} else {
				ps.UEIPv6Prefix = (&net.IPNet{IP: ip.Mask(net.CIDRMask(64, 128)), Mask: net.CIDRMask(64, 128)}).String()
			}
		}
		aid, _ := r.i64("apn")
		for _, id := range apnRules[aid] {
			if n := ruleNames[id]; n != "" {
				ps.Rules = append(ps.Rules, n)
			}
		}
		if err := put(ps); err != nil {
			return nil, err
		}
	}

	// --- member -----------------------------------------------------------------------------
	mem := &model.Member{ID: plan.MemberID, Name: plan.MemberName, Status: "active", PLMNs: []model.PLMN{{MCC: plan.MCC, MNC: plan.MNC}},
		Realm: plan.Realm, IMSDomain: plan.IMSDomain, Services: plan.Services, IMS: model.IMSSettings{SCSCFNames: plan.SCSCFPool},
		RoamingRules: plan.RoamingRules, NumberRanges: numberRanges(msisdns), Notes: "Imported from VectorCore", Meta: meta}
	if _, err := query(ctx, tx, "roaming_rules", func(r row) error {
		mem.RoamingRules = append(mem.RoamingRules, model.RoamingRule{Name: r.str("name"), MCC: r.str("mcc"), MNC: r.str("mnc"),
			Allow: r.boolean("allow"), Enabled: r.boolean("enabled")})
		return nil
	}); err != nil {
		return nil, fmt.Errorf("roaming_rules: %w", err)
	}
	if err := put(mem); err != nil {
		return nil, err
	}

	// --- EIR, device history and TAC database -----------------------------------------------
	if _, err := query(ctx, tx, "eir", func(r row) error {
		code, _ := r.i64("match_response_code")
		mode, _ := r.i64("regex_mode")
		e := &model.Equipment{IMEI: r.str("imei"), IMSI: r.str("imsi"), Status: EIRStatus(code), Regex: mode == 1,
			Reason: "Imported from VectorCore eir " + r.str("eir_id"), Meta: meta}
		if !e.Regex && len(e.IMEI) == 15 {
			e.IMEI = e.IMEI[:14]
		}
		if e.IMEI == "" {
			return nil
		}
		return put(e)
	}); err != nil {
		return nil, fmt.Errorf("eir: %w", err)
	}
	if _, err := query(ctx, tx, "eir_history", func(r row) error {
		code, _ := r.i64("match_response_code")
		t := r.tm("imsi_imei_timestamp")
		x := store.IMEISighting{IMSI: r.str("imsi"), IMEI: r.str("imei"), Source: "vectorcore", Status: EIRStatus(code)}
		if t != nil {
			x.FirstSeen, x.LastSeen = *t, *t
		}
		if x.IMSI == "" || len(x.IMEI) < 8 {
			return nil
		}
		x.IMEI, x.SV = store.NormalizeIMEI(x.IMEI, "")
		rep.Counts["imei"]++
		return w.Sighting(x)
	}); err != nil {
		return nil, fmt.Errorf("eir_history: %w", err)
	}
	if _, err := query(ctx, tx, "tac", func(r row) error {
		t := store.TAC{TAC: r.str("tac"), Make: r.str("make"), Model: r.str("model")}
		if len(t.TAC) != 8 {
			return nil
		}
		rep.Counts["tac"]++
		return w.Device(t)
	}); err != nil {
		return nil, fmt.Errorf("tac: %w", err)
	}

	// --- operation log (metadata only) and NF identity ----------------------------------------
	if _, err := query(ctx, tx, "operation_log", func(r row) error {
		t := r.tm("timestamp")
		if t == nil {
			t = &now
		}
		rep.Counts["audit"]++
		return w.Audit(model.AuditEntry{Time: *t, Actor: "vectorcore", MemberID: plan.MemberID, Action: r.str("operation"),
			Entity: "vectorcore." + r.str("table_name"), EntityID: r.str("item_id"), Detail: "VectorCore operation " + r.str("operation_id"), Site: "vectorcore"})
	}); err != nil {
		return nil, fmt.Errorf("operation_log: %w", err)
	}
	if plan.NFInstanceID != "" {
		if err := w.Meta("udm.nf_instance_id", plan.NFInstanceID); err != nil {
			return nil, err
		}
	}
	if postgres {
		d, err := SourceKeyDigest(ctx, tx)
		if err != nil {
			warn("PostgreSQL could not compute the source key digest: %v", err)
		} else {
			rep.SourceDigest = d
		}
	}
	return rep, nil
}

func isolation(postgres bool) sql.IsolationLevel {
	if postgres {
		return sql.LevelRepeatableRead
	}
	return sql.LevelDefault
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// numberRanges covers the imported MSISDNs with blocks of 1000 numbers so
// the subscribers stay valid under Hyperion's number range enforcement.
func numberRanges(msisdns map[string]bool) []model.NumberRange {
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
	var out []model.NumberRange
	for _, k := range keys {
		out = append(out, model.NumberRange{Start: k + "000", End: k + "999", Service: "mobile", Label: "Imported from VectorCore"})
	}
	return out
}

// SourceKeyDigest has PostgreSQL itself compute the key digest of the
// VectorCore auc table (built-in sha256, PostgreSQL 11 or later), so the
// comparison with Hyperion does not depend on Hyperion's own code.
func SourceKeyDigest(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}) (string, error) {
	var d sql.NullString
	err := q.QueryRowContext(ctx, `SELECT encode(sha256(convert_to(string_agg(line, E'\n' ORDER BY line COLLATE "C"), 'UTF8')), 'hex')
		FROM (SELECT imsi || ':' || encode(sha256(decode(ki, 'hex')), 'hex') || ':' || encode(sha256(decode(opc, 'hex')), 'hex') AS line
		      FROM auc WHERE coalesce(imsi, '') <> '') x`).Scan(&d)
	if err != nil {
		return "", err
	}
	if !d.Valid {
		return emptyDigest(), nil
	}
	return d.String, nil
}

func emptyDigest() string {
	h := sha256.Sum256(nil)
	return hex.EncodeToString(h[:])
}

// pgwIdentity returns the PGW's Diameter identity. VectorCore records the
// peer's transport address (IP:port) as serving_pgw, but every Gx
// Session-Id begins with the PCEF's DiameterIdentity (RFC 6733 §8.8).
func pgwIdentity(serving, sessionID string) string {
	if h, _, ok := strings.Cut(sessionID, ";"); ok && isDiameterIdentity(h) {
		return h
	}
	return serving
}

func isDiameterIdentity(s string) bool {
	return s != "" && strings.Contains(s, ".") && !strings.ContainsAny(s, ":/ []") && net.ParseIP(s) == nil
}
