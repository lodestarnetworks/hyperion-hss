package api

import (
	"context"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/auth"
	"lodestarnetworks.co.uk/hyperion/internal/federation"
	"lodestarnetworks.co.uk/hyperion/internal/gsup"
	"lodestarnetworks.co.uk/hyperion/internal/model"
	"lodestarnetworks.co.uk/hyperion/internal/s6a"
	"lodestarnetworks.co.uk/hyperion/internal/store"
)

type keysInput struct {
	K              string  `json:"k"`
	OPc            string  `json:"opc,omitempty"`
	OP             string  `json:"op,omitempty"`
	TOPc           string  `json:"topc,omitempty"`
	TOP            string  `json:"top,omitempty"`
	DigestPassword string  `json:"digest_password,omitempty"`
	SQN            *uint64 `json:"sqn,omitempty"`
}

type subscriberInput struct {
	model.Subscriber
	Keys *keysInput `json:"keys,omitempty"`
}

func (s *Server) scopedSubscriber(r *http.Request, p *Principal) (*model.Subscriber, error) {
	sub, err := s.c.Store.Subscriber(r.Context(), r.PathValue("imsi"))
	if err != nil {
		return nil, err
	}
	if !p.Allows(sub.MemberID) {
		return nil, store.ErrNotFound
	}
	return sub, nil
}

func (s *Server) listSubscribers(w http.ResponseWriter, r *http.Request, p *Principal) {
	q := r.URL.Query()
	f := store.Filter{Member: q.Get("member"), Status: q.Get("status"), Search: q.Get("q"),
		Limit: queryInt(r, "limit", 50), Offset: queryInt(r, "offset", 0)}
	if f.Limit > 1000 {
		f.Limit = 1000
	}
	if p.Member != "" {
		f.Member = p.Member
	}
	subs, total, err := store.List[model.Subscriber](r.Context(), s.c.Store, f)
	if err != nil {
		s.fail(w, err)
		return
	}
	type row struct {
		*model.Subscriber
		Attached      bool   `json:"attached"`
		IMSRegistered bool   `json:"ims_registered"`
		VisitedPLMN   string `json:"visited_plmn,omitempty"`
	}
	out := make([]row, 0, len(subs))
	for _, sub := range subs {
		rw := row{Subscriber: sub}
		if st, _ := s.c.Store.EPSState(r.Context(), sub.IMSI); st != nil {
			rw.Attached = st.DocStatus() == "attached"
			rw.VisitedPLMN = st.VisitedPLMN
		}
		if st, _ := s.c.Store.IMSState(r.Context(), sub.IMSI); st != nil {
			rw.IMSRegistered = st.DocStatus() == "registered"
		}
		out = append(out, rw)
	}
	writeJSON(w, 200, map[string]any{"items": out, "total": total})
}

func (s *Server) getSubscriber(w http.ResponseWriter, r *http.Request, p *Principal) {
	sub, err := s.scopedSubscriber(r, p)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, 200, sub)
}

// applyDefaults fills sensible values for omitted fields.
func applyDefaults(sub *model.Subscriber, mem *model.Member) { model.ApplyDefaults(sub, mem) }

func (s *Server) buildSecrets(sub *model.Subscriber, in *keysInput) (*model.Secrets, error) {
	bad := func(msg string) error { return &federation.ValidationError{Problems: []string{msg}} }
	dec := func(name, v string, sizes ...int) ([]byte, error) {
		b, err := hex.DecodeString(strings.TrimSpace(v))
		if err != nil {
			return nil, bad(name + " must be hex")
		}
		for _, n := range sizes {
			if len(b) == n {
				return b, nil
			}
		}
		return nil, bad(fmt.Sprintf("%s must be %v bytes", name, sizes))
	}
	sec := &model.Secrets{IMSI: sub.IMSI, DigestPassword: in.DigestPassword}
	var err error
	switch sub.Auth.Algorithm {
	case "milenage":
		if sec.K, err = dec("k", in.K, 16); err != nil {
			return nil, err
		}
		switch {
		case in.OPc != "":
			sec.OP, err = dec("opc", in.OPc, 16)
		case in.OP != "":
			var op []byte
			if op, err = dec("op", in.OP, 16); err == nil {
				sec.OP, err = auth.ComputeOPc(sec.K, op) // OP itself is never stored
			}
		default:
			err = bad("milenage requires opc or op")
		}
	case "tuak":
		if sec.K, err = dec("k", in.K, 16, 32); err != nil {
			return nil, err
		}
		p := auth.DefaultTuakParams
		if sub.Auth.Tuak != nil {
			p = *sub.Auth.Tuak
		}
		switch {
		case in.TOPc != "":
			if sec.OP, err = dec("topc", in.TOPc, 32); err == nil {
				_, err = auth.NewTuak(sec.K, sec.OP, true, p)
			}
		case in.TOP != "":
			var top []byte
			if top, err = dec("top", in.TOP, 32); err == nil {
				var t *auth.Tuak
				if t, err = auth.NewTuak(sec.K, top, false, p); err == nil {
					sec.OP = t.TOPc()
				}
			}
		default:
			err = bad("tuak requires topc or top")
		}
	case "xor":
		sec.K, err = dec("k", in.K, 16)
	default:
		err = bad("unknown algorithm")
	}
	if err != nil {
		return nil, err
	}
	sub.Auth.OPType, sub.Auth.KeySet = "opc", true
	return sec, nil
}

func (s *Server) createSubscriber(w http.ResponseWriter, r *http.Request, p *Principal) {
	var in subscriberInput
	if err := readJSON(r, &in); err != nil {
		s.fail(w, err)
		return
	}
	sub, err := s.create(r.Context(), p, &in.Subscriber, in.Keys)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, 201, sub)
}

func (s *Server) create(ctx context.Context, p *Principal, sub *model.Subscriber, keys *keysInput) (*model.Subscriber, error) {
	if p.Member != "" {
		sub.MemberID = p.Member
	}
	if sub.MemberID == "" {
		if m := s.c.Policy.MemberForIMSI(ctx, sub.IMSI); m != nil {
			sub.MemberID = m.ID
		}
	}
	mem, err := s.c.Policy.Member(ctx, sub.MemberID)
	if err != nil {
		return nil, &federation.ValidationError{Problems: []string{"member_id is required and must exist"}}
	}
	if _, err := s.c.Store.Subscriber(ctx, sub.IMSI); err == nil {
		return nil, &store.ConflictError{KeyKind: "imsi", Key: sub.IMSI, OwnerKind: "subscriber", OwnerID: sub.IMSI}
	}
	// Without keys in the request, a card from the SIM inventory supplies them.
	if keys == nil {
		if card, err := store.Get[model.SIMCard](ctx, s.c.Store, sub.IMSI); err == nil && card.MemberID == sub.MemberID {
			if _, err := s.c.Store.GetSecrets(ctx, sub.IMSI); err == nil {
				sub.Auth.KeySet = true
				if card.Algorithm != "" {
					sub.Auth.Algorithm = card.Algorithm
				}
				if card.AMF != "" {
					sub.Auth.AMF = card.AMF
				}
				if card.OPType != "" {
					sub.Auth.OPType = card.OPType
				}
				if sub.ICCID == "" {
					sub.ICCID = card.ICCID
				}
			}
		}
	}
	if mem.MaxSubscribers > 0 {
		if _, n, _ := store.List[model.Subscriber](ctx, s.c.Store, store.Filter{Member: mem.ID, Limit: 1}); n >= mem.MaxSubscribers {
			return nil, &federation.ValidationError{Problems: []string{fmt.Sprintf("member %s has reached its limit of %d subscribers", mem.ID, mem.MaxSubscribers)}}
		}
	}
	applyDefaults(sub, mem)
	if err := s.c.Policy.ValidateSubscriber(ctx, sub, mem); err != nil {
		return nil, err
	}
	var sec *model.Secrets
	if keys != nil {
		if sec, err = s.buildSecrets(sub, keys); err != nil {
			return nil, err
		}
	}
	sub.Meta = model.Meta{}
	if err := s.c.Store.Put(ctx, sub); err != nil {
		return nil, err
	}
	if sec != nil {
		if err := s.c.Store.PutSecrets(ctx, sub.MemberID, sec); err != nil {
			return nil, err
		}
		if keys.SQN != nil {
			_ = s.c.Store.SetSQN(ctx, sub.IMSI, *keys.SQN)
		}
	}
	s.c.Audit(ctx, p.Name, sub.MemberID, "create", "subscriber", sub.IMSI, sub.MSISDN)
	return sub, nil
}

func (s *Server) updateSubscriber(w http.ResponseWriter, r *http.Request, p *Principal) {
	old, err := s.scopedSubscriber(r, p)
	if err != nil {
		s.fail(w, err)
		return
	}
	var in subscriberInput
	if err := readJSON(r, &in); err != nil {
		s.fail(w, err)
		return
	}
	sub := &in.Subscriber
	sub.IMSI, sub.MemberID = old.IMSI, old.MemberID
	mem, err := s.c.Policy.Member(r.Context(), sub.MemberID)
	if err != nil {
		s.fail(w, err)
		return
	}
	sub.Auth.KeySet, sub.Auth.OPType = old.Auth.KeySet, old.Auth.OPType
	if sub.Auth.Algorithm != old.Auth.Algorithm && in.Keys == nil {
		s.fail(w, &federation.ValidationError{Problems: []string{"changing the algorithm requires new keys"}})
		return
	}
	applyDefaults(sub, mem)
	if err := s.c.Policy.ValidateSubscriber(r.Context(), sub, mem); err != nil {
		s.fail(w, err)
		return
	}
	var sec *model.Secrets
	if in.Keys != nil {
		if sec, err = s.buildSecrets(sub, in.Keys); err != nil {
			s.fail(w, err)
			return
		}
	}
	sub.Meta = old.Meta
	if err := s.c.Store.Put(r.Context(), sub); err != nil {
		s.fail(w, err)
		return
	}
	if sec != nil {
		if err := s.c.Store.PutSecrets(r.Context(), sub.MemberID, sec); err != nil {
			s.fail(w, err)
			return
		}
	}
	s.c.Audit(r.Context(), p.Name, sub.MemberID, "update", "subscriber", sub.IMSI, "")
	s.propagate(old, sub)
	writeJSON(w, 200, sub)
}

// propagate pushes provisioning changes to serving nodes (IDR, PPR, CLR, RTR).
func (s *Server) propagate(old, sub *model.Subscriber) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if sub.Status == "suspended" && old.Status != "suspended" {
			_ = s.c.S6a.CancelLocation(ctx, sub.IMSI, s6a.CancelSubscriptionWithdrawal, false)
			_ = s.c.Cx.Deregister(ctx, sub.IMSI, 0, "subscription suspended")
			if s.c.GSUP != nil {
				_ = s.c.GSUP.Withdraw(ctx, sub.IMSI)
			}
			if s.c.UDM != nil {
				_ = s.c.UDM.Deregister(ctx, sub.IMSI, "SUBSCRIPTION_WITHDRAWN")
			}
			return
		}
		epsChanged := !reflect.DeepEqual(old.EPS, sub.EPS) || old.MSISDN != sub.MSISDN || old.Status != sub.Status ||
			!reflect.DeepEqual(old.Barring, sub.Barring) || old.NonEPC != sub.NonEPC
		if epsChanged {
			if err := s.c.S6a.PushSubscription(ctx, sub.IMSI); err != nil && !errors.Is(err, s6a.ErrNotRegistered) {
				s.log.Warn("Insert-Subscriber-Data failed", "imsi", sub.IMSI, "err", err)
			}
			if s.c.GSUP != nil {
				if err := s.c.GSUP.PushSubscriberData(ctx, sub.IMSI); err != nil && !errors.Is(err, gsup.ErrNotRegistered) {
					s.log.Warn("GSUP InsertSubscriberData failed", "imsi", sub.IMSI, "err", err)
				}
			}
		}
		if s.c.UDM != nil && (epsChanged || !reflect.DeepEqual(old.FiveG, sub.FiveG)) {
			s.c.UDM.NotifyDataChange(ctx, sub.IMSI)
		}
		if !reflect.DeepEqual(old.IMS, sub.IMS) {
			if !sub.IMS.Enabled {
				_ = s.c.Cx.Deregister(ctx, sub.IMSI, 0, "IMS subscription withdrawn")
			} else if err := s.c.Cx.PushProfile(ctx, sub.IMSI); err != nil {
				s.log.Debug("Push-Profile not sent", "imsi", sub.IMSI, "err", err)
			}
		}
	}()
}

func (s *Server) deleteSubscriber(w http.ResponseWriter, r *http.Request, p *Principal) {
	sub, err := s.scopedSubscriber(r, p)
	if err != nil {
		s.fail(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	_ = s.c.S6a.CancelLocation(ctx, sub.IMSI, s6a.CancelSubscriptionWithdrawal, false)
	_ = s.c.Cx.Deregister(ctx, sub.IMSI, 0, "subscription withdrawn")
	if s.c.GSUP != nil {
		_ = s.c.GSUP.Withdraw(ctx, sub.IMSI)
	}
	if s.c.UDM != nil {
		_ = s.c.UDM.Deregister(ctx, sub.IMSI, "SUBSCRIPTION_WITHDRAWN")
	}
	st := s.c.Store
	if d, err := store.Get[model.SecretDoc](ctx, st, sub.IMSI); err == nil {
		_ = st.Delete(ctx, d)
	}
	if e, _ := st.EPSState(ctx, sub.IMSI); e != nil {
		_ = st.Delete(ctx, e)
	}
	if i, _ := st.IMSState(ctx, sub.IMSI); i != nil {
		_ = st.Delete(ctx, i)
	}
	if err := st.Delete(ctx, sub); err != nil {
		s.fail(w, err)
		return
	}
	s.c.Audit(r.Context(), p.Name, sub.MemberID, "delete", "subscriber", sub.IMSI, sub.MSISDN)
	writeJSON(w, 200, map[string]string{"status": "deleted"})
}

func (s *Server) setKeys(w http.ResponseWriter, r *http.Request, p *Principal) {
	sub, err := s.scopedSubscriber(r, p)
	if err != nil {
		s.fail(w, err)
		return
	}
	var in keysInput
	if err := readJSON(r, &in); err != nil {
		s.fail(w, err)
		return
	}
	sec, err := s.buildSecrets(sub, &in)
	if err != nil {
		s.fail(w, err)
		return
	}
	if err := s.c.Store.PutSecrets(r.Context(), sub.MemberID, sec); err != nil {
		s.fail(w, err)
		return
	}
	if err := s.c.Store.Put(r.Context(), sub); err != nil {
		s.fail(w, err)
		return
	}
	if in.SQN != nil {
		_ = s.c.Store.SetSQN(r.Context(), sub.IMSI, *in.SQN)
	}
	s.c.Audit(r.Context(), p.Name, sub.MemberID, "set_keys", "subscriber", sub.IMSI, sub.Auth.Algorithm)
	writeJSON(w, 200, map[string]any{"status": "keys stored", "auth": sub.Auth})
}

func (s *Server) subscriberState(w http.ResponseWriter, r *http.Request, p *Principal) {
	sub, err := s.scopedSubscriber(r, p)
	if err != nil {
		s.fail(w, err)
		return
	}
	ctx := r.Context()
	eps, _ := s.c.Store.EPSState(ctx, sub.IMSI)
	imsSt, _ := s.c.Store.IMSState(ctx, sub.IMSI)
	sqn, _ := s.c.Store.GetSQN(ctx, sub.IMSI)
	b := s.c.Cfg.Auth.IndBits
	out := map[string]any{"eps": eps, "ims": imsSt,
		"sqn": map[string]any{"value": sqn, "hex": fmt.Sprintf("%012x", sqn), "seq": sqn >> b, "ind": sqn & (1<<b - 1)}}
	if eps != nil && eps.IMEI != "" {
		if t, err := s.c.Store.LookupTAC(ctx, eps.IMEI); err == nil {
			out["device"] = t
		}
	}
	writeJSON(w, 200, out)
}

func (s *Server) subscriberAction(w http.ResponseWriter, r *http.Request, p *Principal) {
	sub, err := s.scopedSubscriber(r, p)
	if err != nil {
		s.fail(w, err)
		return
	}
	var body struct {
		SQN    *uint64 `json:"sqn,omitempty"`
		Reason string  `json:"reason,omitempty"`
	}
	if r.ContentLength > 0 {
		if err := readJSON(r, &body); err != nil {
			s.fail(w, err)
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	action := r.PathValue("action")
	var res any = map[string]string{"status": "done"}
	switch action {
	case "cancel-location":
		err = s.c.S6a.CancelLocation(ctx, sub.IMSI, s6a.CancelSubscriptionWithdrawal, true)
		if s.c.GSUP != nil {
			if gerr := s.c.GSUP.Withdraw(ctx, sub.IMSI); gerr == nil && errors.Is(err, s6a.ErrNotRegistered) {
				err = nil
			}
		}
	case "push-profile":
		e1 := s.c.S6a.PushSubscription(ctx, sub.IMSI)
		e2 := s.c.Cx.PushProfile(ctx, sub.IMSI)
		e3 := errors.New("2G/3G not registered")
		if s.c.GSUP != nil {
			e3 = s.c.GSUP.PushSubscriberData(ctx, sub.IMSI)
		}
		if e1 != nil && e2 != nil && e3 != nil {
			err = fmt.Errorf("S6a: %v; Cx: %v; GSUP: %v", e1, e2, e3)
		}
	case "ims-deregister":
		err = s.c.Cx.Deregister(ctx, sub.IMSI, 0, body.Reason)
	case "reset-sqn":
		v := uint64(0)
		if body.SQN != nil {
			v = *body.SQN
		}
		err = s.c.Store.SetSQN(ctx, sub.IMSI, v)
	case "clear-state":
		if e, _ := s.c.Store.EPSState(ctx, sub.IMSI); e != nil {
			err = s.c.Store.Delete(ctx, e)
		}
		if i, _ := s.c.Store.IMSState(ctx, sub.IMSI); i != nil && err == nil {
			err = s.c.Store.Delete(ctx, i)
		}
	case "alert-sms":
		res = map[string]int{"alerts_sent": s.c.S6c.AlertServiceCentres(ctx, sub.IMSI)}
	case "pcscf-restore":
		var n int
		n, err = s.c.RestorePCSCF(ctx, sub.IMSI, "operator "+p.Name)
		res = map[string]int{"nodes": n}
	default:
		writeErr(w, 404, "unknown action")
		return
	}
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	s.c.Audit(r.Context(), p.Name, sub.MemberID, action, "subscriber", sub.IMSI, body.Reason)
	writeJSON(w, 200, res)
}

// --- bulk import --------------------------------------------------------------------

type importResult struct {
	Created int           `json:"created"`
	Failed  []importError `json:"failed"`
}

type importError struct {
	Line  int    `json:"line"`
	IMSI  string `json:"imsi"`
	Error string `json:"error"`
}

// importSubscribers accepts SIM vendor CSV output (header row required;
// recognised columns: imsi, msisdn, k|ki, opc, op, amf, algorithm, label,
// member_id, status, apns, default_apn, ims) or a JSON array of subscribers.
// Query parameters supply defaults: member, apns, default_apn, ims, template.
func (s *Server) importSubscribers(w http.ResponseWriter, r *http.Request, p *Principal) {
	q := r.URL.Query()
	base := model.Subscriber{MemberID: q.Get("member"), EPS: model.EPSProfile{Enabled: true}}
	if t := q.Get("template"); t != "" {
		tpl, err := s.c.Store.Subscriber(r.Context(), t)
		if err != nil || !p.Allows(tpl.MemberID) {
			writeErr(w, 404, "template subscriber not found")
			return
		}
		base = *tpl
		base.Meta, base.IMS.IMPI, base.IMS.IMPUs, base.MSISDN, base.AMSISDNs, base.Label = model.Meta{}, "", nil, "", nil, ""
	}
	if v := q.Get("apns"); v != "" {
		base.EPS.APNs = strings.Split(v, ",")
	}
	if v := q.Get("default_apn"); v != "" {
		base.EPS.DefaultAPN = v
	}
	if q.Get("ims") == "true" {
		base.IMS.Enabled = true
	}
	res := importResult{Failed: []importError{}}
	add := func(line int, sub model.Subscriber, keys *keysInput) {
		if _, err := s.create(r.Context(), p, &sub, keys); err != nil {
			res.Failed = append(res.Failed, importError{line, sub.IMSI, err.Error()})
			return
		}
		res.Created++
	}
	if strings.Contains(r.Header.Get("Content-Type"), "json") {
		var items []subscriberInput
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<20)).Decode(&items); err != nil {
			writeErr(w, 422, "invalid JSON array")
			return
		}
		for i, it := range items {
			add(i+1, it.Subscriber, it.Keys)
		}
		writeJSON(w, 200, res)
		return
	}
	cr := csv.NewReader(http.MaxBytesReader(w, r.Body, 64<<20))
	cr.TrimLeadingSpace, cr.FieldsPerRecord, cr.Comment = true, -1, '#'
	header, err := cr.Read()
	if err != nil {
		writeErr(w, 422, "CSV header row required")
		return
	}
	col := map[string]int{}
	for i, h := range header {
		col[strings.ToLower(strings.TrimSpace(h))] = i
	}
	get := func(rec []string, names ...string) string {
		for _, n := range names {
			if i, ok := col[n]; ok && i < len(rec) {
				return strings.TrimSpace(rec[i])
			}
		}
		return ""
	}
	if _, ok := col["imsi"]; !ok {
		writeErr(w, 422, "CSV must have an imsi column")
		return
	}
	line := 1
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		line++
		if err != nil {
			res.Failed = append(res.Failed, importError{Line: line, Error: err.Error()})
			continue
		}
		sub := base
		sub.EPS.APNs = append([]string(nil), base.EPS.APNs...)
		sub.IMSI, sub.MSISDN, sub.Label = get(rec, "imsi"), get(rec, "msisdn"), get(rec, "label", "iccid")
		if v := get(rec, "member_id", "member"); v != "" {
			sub.MemberID = v
		}
		if v := get(rec, "status"); v != "" {
			sub.Status = v
		}
		if v := get(rec, "algorithm"); v != "" {
			sub.Auth.Algorithm = strings.ToLower(v)
		}
		if v := get(rec, "amf"); v != "" {
			sub.Auth.AMF = v
		}
		if v := get(rec, "apns"); v != "" {
			sub.EPS.APNs = strings.Split(v, ";")
		}
		if v := get(rec, "default_apn"); v != "" {
			sub.EPS.DefaultAPN = v
		}
		if v := get(rec, "ims"); v != "" {
			sub.IMS.Enabled, _ = strconv.ParseBool(v)
		}
		var keys *keysInput
		if k := get(rec, "k", "ki"); k != "" {
			keys = &keysInput{K: k, OPc: get(rec, "opc"), OP: get(rec, "op"), TOPc: get(rec, "topc"), TOP: get(rec, "top")}
		}
		add(line, sub, keys)
	}
	s.c.Audit(r.Context(), p.Name, base.MemberID, "import", "subscriber", "", fmt.Sprintf("created %d, failed %d", res.Created, len(res.Failed)))
	writeJSON(w, 200, res)
}

// --- tools ------------------------------------------------------------------------------

func (s *Server) toolVectors(w http.ResponseWriter, r *http.Request, p *Principal) {
	var in struct {
		Algorithm string           `json:"algorithm"`
		K         string           `json:"k"`
		OPc       string           `json:"opc"`
		OP        string           `json:"op"`
		TOP       string           `json:"top"`
		TOPc      string           `json:"topc"`
		RAND      string           `json:"rand"`
		SQN       string           `json:"sqn"`
		AMF       string           `json:"amf"`
		PLMN      string           `json:"plmn"`
		Tuak      *auth.TuakParams `json:"tuak"`
	}
	if err := readJSON(r, &in); err != nil {
		s.fail(w, err)
		return
	}
	sub := &model.Subscriber{IMSI: "tool", Auth: model.AuthProfile{Algorithm: in.Algorithm, Tuak: in.Tuak}}
	if sub.Auth.Algorithm == "" {
		sub.Auth.Algorithm = "milenage"
	}
	sec, err := s.buildSecrets(sub, &keysInput{K: in.K, OPc: in.OPc, OP: in.OP, TOP: in.TOP, TOPc: in.TOPc})
	if err != nil {
		s.fail(w, err)
		return
	}
	var alg auth.Algorithm
	switch sub.Auth.Algorithm {
	case "milenage":
		alg, err = auth.NewMilenage(sec.K, sec.OP, true)
	case "tuak":
		pp := auth.DefaultTuakParams
		if in.Tuak != nil {
			pp = *in.Tuak
		}
		alg, err = auth.NewTuak(sec.K, sec.OP, true, pp)
	default:
		alg, err = auth.NewXOR(sec.K)
	}
	if err != nil {
		s.fail(w, &federation.ValidationError{Problems: []string{err.Error()}})
		return
	}
	randV, _ := hex.DecodeString(in.RAND)
	if len(randV) != 16 {
		randV = auth.NewRAND()
	}
	sqnB, _ := hex.DecodeString(in.SQN)
	if len(sqnB) != 6 {
		sqnB = make([]byte, 6)
	}
	amfB, _ := hex.DecodeString(in.AMF)
	var amf [2]byte
	if len(amfB) == 2 {
		copy(amf[:], amfB)
	} else {
		amf = [2]byte{0x80, 0}
	}
	q := auth.Generate(alg, randV, auth.SQNFromBytes(sqnB), amf)
	out := map[string]string{"opc": hex.EncodeToString(sec.OP), "rand": hex.EncodeToString(q.RAND), "xres": hex.EncodeToString(q.XRES),
		"autn": hex.EncodeToString(q.AUTN), "ck": hex.EncodeToString(q.CK), "ik": hex.EncodeToString(q.IK), "ak": hex.EncodeToString(q.AK),
		"mac_s": hex.EncodeToString(alg.F1Star(randV, sqnB, []byte{0, 0})), "ak_star": hex.EncodeToString(alg.F5Star(randV)),
		"sres": hex.EncodeToString(auth.C2(q.XRES)), "kc": hex.EncodeToString(auth.C3(q.CK, q.IK))}
	if pl, err := model.ParsePLMN(in.PLMN); err == nil {
		out["kasme"] = hex.EncodeToString(auth.KASME(q.CK, q.IK, pl.Bytes(), q.SQNxorAK))
	}
	s.c.Audit(r.Context(), p.Name, p.Member, "compute_vectors", "tool", "", sub.Auth.Algorithm)
	writeJSON(w, 200, out)
}

func (s *Server) toolSUCI(w http.ResponseWriter, r *http.Request, p *Principal) {
	var in struct {
		SUCI string `json:"suci"`
	}
	if err := readJSON(r, &in); err != nil {
		s.fail(w, err)
		return
	}
	su, err := auth.ParseSUCI(in.SUCI)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	imsi, err := s.c.ResolveSUPI(in.SUCI)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	scheme := fmt.Sprint(su.Scheme)
	if su.Scheme == auth.SchemeNull {
		scheme = "null"
	}
	writeJSON(w, 200, map[string]string{"supi": "imsi-" + imsi, "scheme": scheme})
}
