package api

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"lodestarnetworks.co.uk/hyperion/internal/federation"
	"lodestarnetworks.co.uk/hyperion/internal/model"
	"lodestarnetworks.co.uk/hyperion/internal/store"
)

// simSecretColumns are card administration secrets kept with the keys.
var simSecretColumns = []string{"pin1", "pin2", "puk1", "puk2", "adm1", "kid", "kic", "psk", "des", "lpa", "misc1", "misc2", "misc3", "misc4"}

func algorithmName(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "3", "milenage":
		return "milenage"
	case "tuak":
		return "tuak"
	case "xor", "0":
		return "xor"
	}
	return strings.ToLower(v)
}

// importSIMs loads a SIM inventory CSV (header row required): imsi, ki or k,
// opc or op, and optionally iccid, amf, algorithm, vendor, batch, esim and
// the card secrets pin1, pin2, puk1, puk2, adm1, kid, kic, psk, des, lpa.
// Keys are sealed immediately; a subscriber provisioned later for one of
// these IMSIs picks them up without the keys being sent again.
func (s *Server) importSIMs(w http.ResponseWriter, r *http.Request, p *Principal) {
	member := r.URL.Query().Get("member")
	if p.Member != "" {
		member = p.Member
	}
	mem, err := s.c.Policy.Member(r.Context(), member)
	if err != nil {
		writeErr(w, 422, "validation failed", "member is required and must exist")
		return
	}
	replace := r.URL.Query().Get("replace") == "true"
	cr := csv.NewReader(http.MaxBytesReader(w, r.Body, 64<<20))
	cr.FieldsPerRecord = -1
	header, err := cr.Read()
	if err != nil {
		writeErr(w, 422, "CSV header row is required")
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
		writeErr(w, 422, "CSV needs an imsi column")
		return
	}
	imported, skipped, line := 0, 0, 1
	var problems []string
	note := func(msg string) {
		if len(problems) < 25 {
			problems = append(problems, fmt.Sprintf("line %d: %s", line, msg))
		}
	}
	ctx := r.Context()
	for {
		rec, err := cr.Read()
		line++
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			note(err.Error())
			continue
		}
		imsi := get(rec, "imsi")
		if len(imsi) < 6 || len(imsi) > 15 || strings.Trim(imsi, "0123456789") != "" {
			note("imsi must be 6 to 15 digits")
			continue
		}
		if s.c.Policy.Config().EnforceIMSIPrefix && !mem.OwnsIMSI(imsi) {
			note(imsi + " is outside the member's PLMNs")
			continue
		}
		if sub, err := s.c.Store.Subscriber(ctx, imsi); err == nil && sub.Auth.KeySet && !replace {
			skipped++
			continue
		}
		card := &model.SIMCard{IMSI: imsi, ICCID: get(rec, "iccid"), MemberID: mem.ID, Vendor: get(rec, "vendor", "sim_vendor"),
			Batch: get(rec, "batch", "batch_name"), Algorithm: algorithmName(get(rec, "algorithm", "algo")),
			AMF: strings.ToLower(get(rec, "amf")), OPType: "opc"}
		if v := strings.ToLower(get(rec, "esim")); v == "true" || v == "1" || v == "t" || v == "yes" {
			card.ESIM = true
		}
		if card.AMF == "" {
			card.AMF = "8000"
		}
		probe := &model.Subscriber{IMSI: imsi, Auth: model.AuthProfile{Algorithm: card.Algorithm}}
		sec, err := s.buildSecrets(probe, &keysInput{K: get(rec, "ki", "k"), OPc: get(rec, "opc"), OP: get(rec, "op")})
		if err != nil {
			var ve *federation.ValidationError
			if errors.As(err, &ve) {
				note(imsi + ": " + strings.Join(ve.Problems, "; "))
			} else {
				note(imsi + ": " + err.Error())
			}
			continue
		}
		for _, c := range simSecretColumns {
			if v := get(rec, c); v != "" {
				if sec.SIM == nil {
					sec.SIM = map[string]string{}
				}
				sec.SIM[c] = v
			}
		}
		if err := s.c.Store.Put(ctx, card); err != nil {
			note(imsi + ": " + err.Error())
			continue
		}
		if err := s.c.Store.PutSecrets(ctx, mem.ID, sec); err != nil {
			note(imsi + ": " + err.Error())
			continue
		}
		imported++
	}
	s.c.Audit(ctx, p.Name, mem.ID, "import", "sim", "", strconv.Itoa(imported)+" cards")
	writeJSON(w, 200, map[string]any{"imported": imported, "skipped": skipped, "problems": nz(problems)})
}

func (s *Server) listSIMs(w http.ResponseWriter, r *http.Request, p *Principal) {
	q := r.URL.Query()
	f := store.Filter{Search: q.Get("q"), Limit: 100}
	if v, err := strconv.Atoi(q.Get("limit")); err == nil && v > 0 && v <= 500 {
		f.Limit = v
	}
	f.Offset, _ = strconv.Atoi(q.Get("offset"))
	if p.Member != "" {
		f.Member = p.Member
	} else if m := q.Get("member"); m != "" {
		f.Member = m
	}
	cards, total, err := store.List[model.SIMCard](r.Context(), s.c.Store, f)
	if err != nil {
		s.fail(w, err)
		return
	}
	type row struct {
		*model.SIMCard
		Assigned bool `json:"assigned"`
	}
	out := make([]row, 0, len(cards))
	for _, c := range cards {
		_, err := s.c.Store.Subscriber(r.Context(), c.IMSI)
		out = append(out, row{c, err == nil})
	}
	writeJSON(w, 200, map[string]any{"items": out, "total": total})
}

// deleteSIM removes an unassigned card and its keys from the inventory.
func (s *Server) deleteSIM(w http.ResponseWriter, r *http.Request, p *Principal) {
	ctx := r.Context()
	card, err := store.Get[model.SIMCard](ctx, s.c.Store, r.PathValue("imsi"))
	if err != nil || !p.Allows(card.MemberID) {
		writeErr(w, 404, "not found")
		return
	}
	if _, err := s.c.Store.Subscriber(ctx, card.IMSI); err == nil {
		writeErr(w, 409, "in use", "the card is assigned to a subscriber; delete the subscriber first")
		return
	}
	if d, err := store.Get[model.SecretDoc](ctx, s.c.Store, card.IMSI); err == nil {
		_ = s.c.Store.Delete(ctx, d)
	}
	if err := s.c.Store.Delete(ctx, card); err != nil {
		s.fail(w, err)
		return
	}
	s.c.Audit(ctx, p.Name, card.MemberID, "delete", "sim", card.IMSI, card.ICCID)
	writeJSON(w, 200, map[string]string{"status": "deleted"})
}
