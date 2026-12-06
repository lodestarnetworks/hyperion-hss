package api

import (
	"crypto/sha256"
	"crypto/subtle"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/model"
	"lodestarnetworks.co.uk/hyperion/internal/store"
	"lodestarnetworks.co.uk/hyperion/internal/vcimport"
)

// The VectorCore-compatible native API lets tools written against
// VectorCore (routing directories, provisioning discovery, health checks)
// keep working unchanged after the HSS is replaced. It is read-only and
// mirrors VectorCore's paths, X-API-Key authentication, {total, items}
// paging, field names and timestamp formats. Imported subscribers keep
// their VectorCore ids; subscribers created in Hyperion get ids derived
// from the IMSI, which never collide with VectorCore's row ids.

type vcKeys struct{ hashes [][32]byte }

// loadVCKeys reads the configured key files. A file that cannot be read
// is logged and skipped, so the API fails closed rather than open.
func (s *Server) loadVCKeys() *vcKeys {
	k := &vcKeys{}
	for _, f := range s.c.Cfg.Compat.VectorCoreAPI.APIKeyFiles {
		b, err := os.ReadFile(f)
		if err != nil {
			s.log.Warn("VectorCore API key file unreadable", "file", f, "err", err)
			continue
		}
		if v := strings.TrimSpace(string(b)); v != "" {
			k.hashes = append(k.hashes, sha256.Sum256([]byte(v)))
		}
	}
	if len(k.hashes) == 0 {
		s.log.Warn("VectorCore-compatible API has no usable keys; every request is refused")
	}
	return k
}

func (k *vcKeys) allows(key string) bool {
	if key == "" {
		return false
	}
	h := sha256.Sum256([]byte(key))
	ok := 0
	for _, x := range k.hashes {
		ok |= subtle.ConstantTimeCompare(h[:], x[:])
	}
	return ok == 1
}

func (s *Server) vcRoutes(mux *http.ServeMux) {
	if !s.c.Cfg.Compat.VectorCoreAPI.Enabled {
		return
	}
	keys := s.loadVCKeys()
	guard := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !keys.allows(r.Header.Get("X-API-Key")) {
				vcProblem(w, r, http.StatusUnauthorized, "Unauthorized", "a valid X-API-Key is required")
				return
			}
			h(w, r)
		}
	}
	mux.HandleFunc("GET /api/v1/subscriber", guard(s.vcSubscribers))
	mux.HandleFunc("GET /api/v1/ims_subscriber", guard(s.vcIMSSubscribers))
	mux.HandleFunc("GET /api/v1/oam/health", guard(s.vcHealth))
}

func vcSchema(r *http.Request, name string) string {
	return "http://" + r.Host + "/api/v1/schemas/" + name + ".json"
}

func vcProblem(w http.ResponseWriter, r *http.Request, status int, title, detail string) {
	writeJSON(w, status, map[string]any{"$schema": vcSchema(r, "ErrorModel"), "title": title, "status": status, "detail": detail})
}

func vcTime(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// vcID returns the VectorCore id kept in an attribute, or one derived from
// the IMSI (15 digits fit exactly in a JSON number).
func vcID(sub *model.Subscriber, attr string) int64 {
	if v, err := strconv.ParseInt(sub.Attributes[attr], 10, 64); err == nil && v > 0 {
		return v
	}
	v, _ := strconv.ParseInt(sub.IMSI, 10, 64)
	return v
}

func vcPage(r *http.Request) (limit, offset int, ok bool) {
	limit, offset = 100, 0
	q := r.URL.Query()
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 1000 {
			return 0, 0, false
		}
		limit = n
	}
	if v := q.Get("offset"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return 0, 0, false
		}
		offset = n
	}
	return limit, offset, true
}

type vcRow struct {
	id  int64
	sub *model.Subscriber
}

// vcAll lists every subscriber ordered by its VectorCore id, as VectorCore
// pages its table.
func (s *Server) vcAll(r *http.Request, attr string, keep func(*model.Subscriber) bool) ([]vcRow, error) {
	var out []vcRow
	for off := 0; ; off += 1000 {
		subs, total, err := store.List[model.Subscriber](r.Context(), s.c.Store, store.Filter{Limit: 1000, Offset: off})
		if err != nil {
			return nil, err
		}
		for _, sub := range subs {
			if keep == nil || keep(sub) {
				out = append(out, vcRow{vcID(sub, attr), sub})
			}
		}
		if off+1000 >= total {
			break
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].id < out[j].id })
	return out, nil
}

func pageOf(rows []vcRow, limit, offset int) []vcRow {
	if offset >= len(rows) {
		return nil
	}
	return rows[offset:min(offset+limit, len(rows))]
}

// vcSubscribers is GET /api/v1/subscriber.
func (s *Server) vcSubscribers(w http.ResponseWriter, r *http.Request) {
	limit, offset, ok := vcPage(r)
	if !ok {
		vcProblem(w, r, http.StatusUnprocessableEntity, "Unprocessable Entity", "limit must be 1 to 1000 and offset not negative")
		return
	}
	rows, err := s.vcAll(r, vcimport.AttrSubscriberID, nil)
	if err != nil {
		vcProblem(w, r, http.StatusInternalServerError, "Internal Server Error", "subscriber list unavailable")
		return
	}
	ctxIDs := map[string]uint32{}
	if apns, _, err := store.List[model.APNProfile](r.Context(), s.c.Store, store.Filter{}); err == nil {
		for _, a := range apns {
			ctxIDs[a.ID] = a.ContextID
		}
	}
	items := []map[string]any{}
	for _, row := range pageOf(rows, limit, offset) {
		sub := row.sub
		it := map[string]any{"subscriber_id": row.id, "imsi": sub.IMSI, "enabled": sub.Status == "active",
			"auc_id": vcID(sub, vcimport.AttrAUCID), "ue_ambr_dl": sub.EPS.AMBRDL, "ue_ambr_ul": sub.EPS.AMBRUL,
			"roaming_enabled": sub.Roaming.Allowed, "subscribed_rau_tau_timer": sub.EPS.PeriodicTAUTimer,
			"mme_registered_for_sms": false, "sms_register_request": 0, "last_modified": vcTime(sub.UpdatedAt)}
		if sub.MSISDN != "" {
			it["msisdn"] = sub.MSISDN
		}
		if id, ok := ctxIDs[sub.EPS.DefaultAPN]; ok {
			it["default_apn"] = id
		}
		var list []string
		for _, a := range sub.EPS.APNs {
			if id, ok := ctxIDs[a]; ok {
				list = append(list, strconv.FormatUint(uint64(id), 10))
			}
		}
		if len(list) > 0 {
			it["apn_list"] = strings.Join(list, ",")
		}
		if st, _ := s.c.Store.EPSState(r.Context(), sub.IMSI); st != nil {
			if st.MMEHost != "" && !st.PurgedMME {
				it["serving_mme"], it["serving_mme_realm"] = st.MMEHost, st.MMERealm
				if st.MMEUpdatedAt != nil {
					it["serving_mme_timestamp"] = st.MMEUpdatedAt.UTC().Format(time.RFC3339Nano)
				}
			}
			if st.MMENumberForMTSMS != "" {
				it["mme_number_for_mt_sms"] = st.MMENumberForMTSMS
			}
			it["mme_registered_for_sms"] = st.SMSInMME
		}
		items = append(items, it)
	}
	writeJSON(w, http.StatusOK, map[string]any{"$schema": vcSchema(r, "SubscriberListBody"), "total": len(rows), "items": items})
}

// vcIMSSubscribers is GET /api/v1/ims_subscriber.
func (s *Server) vcIMSSubscribers(w http.ResponseWriter, r *http.Request) {
	limit, offset, ok := vcPage(r)
	if !ok {
		vcProblem(w, r, http.StatusUnprocessableEntity, "Unprocessable Entity", "limit must be 1 to 1000 and offset not negative")
		return
	}
	rows, err := s.vcAll(r, vcimport.AttrIMSSubscriberID, func(sub *model.Subscriber) bool { return sub.IMS.Enabled })
	if err != nil {
		vcProblem(w, r, http.StatusInternalServerError, "Internal Server Error", "IMS subscriber list unavailable")
		return
	}
	items := []map[string]any{}
	for _, row := range pageOf(rows, limit, offset) {
		sub := row.sub
		it := map[string]any{"ims_subscriber_id": row.id, "imsi": sub.IMSI, "last_modified": vcTime(sub.UpdatedAt)}
		if sub.MSISDN != "" {
			it["msisdn"] = sub.MSISDN
		}
		if len(sub.AMSISDNs) > 0 {
			it["msisdn_list"] = strings.Join(append([]string{sub.MSISDN}, sub.AMSISDNs...), ",")
		}
		if v, err := strconv.ParseInt(sub.Attributes[vcimport.AttrIFCProfileID], 10, 64); err == nil && v > 0 {
			it["ifc_profile_id"] = v
		}
		items = append(items, it)
	}
	writeJSON(w, http.StatusOK, map[string]any{"$schema": vcSchema(r, "IMSSubscriberListBody"), "total": len(rows), "items": items})
}

// vcHealth is GET /api/v1/oam/health.
func (s *Server) vcHealth(w http.ResponseWriter, r *http.Request) {
	status := "ok"
	if err := s.c.Store.Ping(r.Context()); err != nil || (s.Diameter != nil && !s.Diameter()) {
		status = "degraded"
	}
	writeJSON(w, http.StatusOK, map[string]any{"$schema": vcSchema(r, "HealthResponseBody"), "status": status,
		"uptime_seconds": time.Since(s.c.Started).Seconds(), "started_at": vcTime(s.c.Started), "version": "Hyperion HSS " + s.c.Version})
}
