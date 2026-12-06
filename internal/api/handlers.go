package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/diameter"
	"lodestarnetworks.co.uk/hyperion/internal/federation"
	"lodestarnetworks.co.uk/hyperion/internal/ims"
	"lodestarnetworks.co.uk/hyperion/internal/model"
	"lodestarnetworks.co.uk/hyperion/internal/s6a"
	"lodestarnetworks.co.uk/hyperion/internal/secret"
	"lodestarnetworks.co.uk/hyperion/internal/store"
)

func (s *Server) routes(mux *http.ServeMux) {
	a := func(pattern, level string, h handler) {
		mux.HandleFunc(pattern, s.authed(level, h))
		s.routeTable = append(s.routeTable, routeInfo{pattern, level})
	}
	a("GET /api/v1/auth/me", "read", func(w http.ResponseWriter, r *http.Request, p *Principal) { writeJSON(w, 200, p) })
	a("GET /api/v1/overview", "read", s.overview)
	a("GET /api/v1/system", "read", s.system)

	a("GET /api/v1/members", "read", s.listMembers)
	a("POST /api/v1/members", "federation", s.putMember)
	a("GET /api/v1/members/{id}", "read", s.getMember)
	a("PUT /api/v1/members/{id}", "federation", s.putMember)
	a("DELETE /api/v1/members/{id}", "federation", s.deleteMember)
	a("POST /api/v1/members/{id}/reset", "admin", s.resetMember)

	a("GET /api/v1/subscribers", "read", s.listSubscribers)
	a("POST /api/v1/subscribers", "write", s.createSubscriber)
	a("POST /api/v1/subscribers/import", "write", s.importSubscribers)
	a("GET /api/v1/subscribers/{imsi}", "read", s.getSubscriber)
	a("PUT /api/v1/subscribers/{imsi}", "write", s.updateSubscriber)
	a("DELETE /api/v1/subscribers/{imsi}", "write", s.deleteSubscriber)
	a("PUT /api/v1/subscribers/{imsi}/keys", "write", s.setKeys)
	a("GET /api/v1/subscribers/{imsi}/state", "read", s.subscriberState)
	a("POST /api/v1/subscribers/{imsi}/actions/{action}", "write", s.subscriberAction)

	apn := crud[model.APNProfile]{s: s, entity: "apn_profile", validate: func(ctx context.Context, v *model.APNProfile) error { return federation.ValidateAPN(v) },
		setID: func(v *model.APNProfile, id string) { v.ID = id }, member: func(v *model.APNProfile) *string { return &v.MemberID },
		usedBy: func(sub *model.Subscriber, v *model.APNProfile) bool {
			return sub.EPS.DefaultAPN == v.ID || slices.Contains(sub.EPS.APNs, v.ID)
		}}
	a("GET /api/v1/apn-profiles", "read", apn.list)
	a("POST /api/v1/apn-profiles", "write", apn.put)
	a("GET /api/v1/apn-profiles/{id}", "read", apn.get)
	a("PUT /api/v1/apn-profiles/{id}", "write", apn.put)
	a("DELETE /api/v1/apn-profiles/{id}", "write", apn.del)

	imsp := crud[model.IMSServiceProfile]{s: s, entity: "ims_profile", validate: validateIMSProfile,
		setID: func(v *model.IMSServiceProfile, id string) { v.ID = id }, member: func(v *model.IMSServiceProfile) *string { return &v.MemberID },
		usedBy: func(sub *model.Subscriber, v *model.IMSServiceProfile) bool {
			return sub.IMS.ServiceProfileID == v.ID || slices.ContainsFunc(sub.IMS.IMPUs, func(u model.IMPU) bool { return u.ServiceProfileID == v.ID })
		}}
	a("GET /api/v1/ims-profiles", "read", imsp.list)
	a("POST /api/v1/ims-profiles", "write", imsp.put)
	a("GET /api/v1/ims-profiles/{id}", "read", imsp.get)
	a("PUT /api/v1/ims-profiles/{id}", "write", imsp.put)
	a("DELETE /api/v1/ims-profiles/{id}", "write", imsp.del)

	a("GET /api/v1/backups", "federation", s.listBackups)
	a("POST /api/v1/backups", "federation", s.createBackup)
	a("GET /api/v1/backups/{name}", "federation", s.downloadBackup)
	a("POST /api/v1/backups/{name}/verify", "federation", s.verifyBackup)
	a("POST /api/v1/backups/restore", "federation", s.restoreBackup)
	a("GET /api/v1/system/key-digest", "federation", s.keyDigest)
	a("GET /api/v1/sims", "read", s.listSIMs)
	a("POST /api/v1/sims/import", "write", s.importSIMs)
	a("DELETE /api/v1/sims/{imsi}", "write", s.deleteSIM)
	a("GET /api/v1/tac", "read", s.searchTAC)
	a("GET /api/v1/tac/{tac}", "read", s.lookupTAC)
	a("POST /api/v1/tac/import", "federation", s.importTAC)
	a("GET /api/v1/equipment/sightings", "read", s.sightings)
	a("GET /api/v1/subscribers/{imsi}/imei-history", "read", s.subscriberIMEIs)
	a("GET /api/v1/history", "read", s.history)
	a("POST /api/v1/history/{seq}/revert", "write", s.revert)

	rules := crud[model.ChargingRule]{s: s, entity: "charging_rule", validate: validateChargingRule,
		setID: func(v *model.ChargingRule, id string) { v.ID = id }, member: func(v *model.ChargingRule) *string { return &v.MemberID },
		refs: func(ctx context.Context, v *model.ChargingRule) ([]string, error) {
			apns, _, err := store.List[model.APNProfile](ctx, s.c.Store, store.Filter{})
			var out []string
			for _, a := range apns {
				if slices.Contains(a.ChargingRules, v.ID) {
					out = append(out, "APN profile "+a.ID)
				}
			}
			return out, err
		}}
	a("GET /api/v1/charging-rules", "read", rules.list)
	a("POST /api/v1/charging-rules", "write", rules.put)
	a("GET /api/v1/charging-rules/{id}", "read", rules.get)
	a("PUT /api/v1/charging-rules/{id}", "write", rules.put)
	a("DELETE /api/v1/charging-rules/{id}", "write", rules.del)
	a("GET /api/v1/subscribers/{imsi}/sessions", "read", s.subscriberSessions)
	a("GET /api/v1/interfaces", "read", s.interfaces)

	a("GET /api/v1/roaming", "read", s.listRoaming)
	a("POST /api/v1/roaming", "write", s.putRoaming)
	a("PUT /api/v1/roaming/{id}", "write", s.putRoaming)
	a("DELETE /api/v1/roaming/{id}", "admin", s.deleteRoaming)
	a("POST /api/v1/roaming/check", "read", s.checkRoaming)
	a("GET /api/v1/numbering", "read", s.numbering)

	eq := crud[model.Equipment]{s: s, entity: "equipment", validate: validateEquipment, member: func(v *model.Equipment) *string { return &v.MemberID },
		changed: s.c.InvalidateEIR}
	a("GET /api/v1/equipment", "read", eq.list)
	a("POST /api/v1/equipment", "write", eq.put)
	a("DELETE /api/v1/equipment", "write", s.deleteEquipment)
	a("GET /api/v1/equipment/check", "read", s.checkEquipment)

	a("GET /api/v1/diameter/peers", "read", s.peers)
	a("POST /api/v1/diameter/peers/{host}/disconnect", "federation", s.disconnectPeer)
	a("GET /api/v1/diameter/trace", "read", s.traceQuery)
	a("PUT /api/v1/diameter/trace", "federation", s.traceToggle)
	a("GET /api/v1/diameter/dictionary", "read", s.dictionary)

	a("GET /api/v1/replication", "read", s.replicationStatus)
	a("GET /api/v1/audit", "read", s.audit)

	a("GET /api/v1/users", "admin", s.listUsers)
	a("POST /api/v1/users", "admin", s.putUser)
	a("PUT /api/v1/users/{username}", "admin", s.putUser)
	a("DELETE /api/v1/users/{username}", "admin", s.deleteUser)
	a("GET /api/v1/api-keys", "admin", s.listKeys)
	a("POST /api/v1/api-keys", "admin", s.createKey)
	a("DELETE /api/v1/api-keys/{id}", "admin", s.deleteKey)

	s.featureRoutes(a)

	a("POST /api/v1/tools/vectors", "admin", s.toolVectors)
	a("POST /api/v1/tools/suci", "admin", s.toolSUCI)
}

// --- generic member-scoped CRUD -------------------------------------------------

type crud[T any] struct {
	s        *Server
	entity   string
	validate func(context.Context, *T) error
	setID    func(*T, string)
	member   func(*T) *string
	// usedBy reports subscribers that still reference the document, so a
	// profile in use cannot be deleted and leave dangling references.
	usedBy func(*model.Subscriber, *T) bool
	// changed runs after a successful write or delete.
	changed func()
	// refs lists other documents that still reference this one.
	refs func(context.Context, *T) ([]string, error)
	// redact hides write-only fields (secrets) in responses.
	redact func(*T)
	// keep carries write-only fields over from the stored document when a
	// write leaves them empty.
	keep func(old, v *T)
}

// referencingSubscribers counts subscribers of a member (all members when
// empty) for which match is true, returning up to five example IMSIs.
func referencingSubscribers(ctx context.Context, st *store.Store, member string, match func(*model.Subscriber) bool) (int, []string, error) {
	n, examples := 0, []string{}
	for off := 0; ; off += 1000 {
		subs, total, err := store.List[model.Subscriber](ctx, st, store.Filter{Member: member, Limit: 1000, Offset: off})
		if err != nil {
			return 0, nil, err
		}
		for _, sub := range subs {
			if match(sub) {
				n++
				if len(examples) < 5 {
					examples = append(examples, sub.IMSI)
				}
			}
		}
		if off+1000 >= total {
			return n, examples, nil
		}
	}
}

func (c crud[T]) doc(v *T) model.Doc { return any(v).(model.Doc) }

func (c crud[T]) list(w http.ResponseWriter, r *http.Request, p *Principal) {
	f := store.Filter{Search: r.URL.Query().Get("q"), Member: r.URL.Query().Get("member"),
		Limit: queryInt(r, "limit", 500), Offset: queryInt(r, "offset", 0)}
	if p.Member != "" {
		f.Members = []string{p.Member, ""}
		if f.Member != "" && f.Member != p.Member {
			f.Member = p.Member
		}
	}
	items, total, err := listAny[T](r.Context(), c.s.c.Store, f)
	if err != nil {
		c.s.fail(w, err)
		return
	}
	if c.redact != nil {
		for _, it := range items {
			c.redact(it)
		}
	}
	writeJSON(w, 200, map[string]any{"items": nz(items), "total": total})
}

func listAny[T any](ctx context.Context, st *store.Store, f store.Filter) ([]*T, int, error) {
	switch any(new(T)).(type) {
	case *model.APNProfile:
		v, n, err := store.List[model.APNProfile](ctx, st, f)
		return any(v).([]*T), n, err
	case *model.IMSServiceProfile:
		v, n, err := store.List[model.IMSServiceProfile](ctx, st, f)
		return any(v).([]*T), n, err
	case *model.Equipment:
		v, n, err := store.List[model.Equipment](ctx, st, f)
		return any(v).([]*T), n, err
	case *model.ChargingRule:
		v, n, err := store.List[model.ChargingRule](ctx, st, f)
		return any(v).([]*T), n, err
	case *model.USSDRoute:
		v, n, err := store.List[model.USSDRoute](ctx, st, f)
		return any(v).([]*T), n, err
	case *model.Webhook:
		v, n, err := store.List[model.Webhook](ctx, st, f)
		return any(v).([]*T), n, err
	case *model.UsagePolicy:
		v, n, err := store.List[model.UsagePolicy](ctx, st, f)
		return any(v).([]*T), n, err
	}
	return nil, 0, errors.New("unsupported kind")
}

func getAny[T any](ctx context.Context, st *store.Store, id string) (*T, error) {
	switch any(new(T)).(type) {
	case *model.APNProfile:
		v, err := store.Get[model.APNProfile](ctx, st, id)
		return any(v).(*T), err
	case *model.IMSServiceProfile:
		v, err := store.Get[model.IMSServiceProfile](ctx, st, id)
		return any(v).(*T), err
	case *model.Equipment:
		v, err := store.Get[model.Equipment](ctx, st, id)
		return any(v).(*T), err
	case *model.ChargingRule:
		v, err := store.Get[model.ChargingRule](ctx, st, id)
		return any(v).(*T), err
	case *model.USSDRoute:
		v, err := store.Get[model.USSDRoute](ctx, st, id)
		return any(v).(*T), err
	case *model.Webhook:
		v, err := store.Get[model.Webhook](ctx, st, id)
		return any(v).(*T), err
	case *model.UsagePolicy:
		v, err := store.Get[model.UsagePolicy](ctx, st, id)
		return any(v).(*T), err
	}
	return nil, errors.New("unsupported kind")
}

func nz[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func (c crud[T]) get(w http.ResponseWriter, r *http.Request, p *Principal) {
	v, err := getAny[T](r.Context(), c.s.c.Store, r.PathValue("id"))
	if err != nil || v == nil || !p.Allows(*c.member(v)) && *c.member(v) != "" {
		writeErr(w, 404, "not found")
		return
	}
	if c.redact != nil {
		c.redact(v)
	}
	writeJSON(w, 200, v)
}

var reID = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

func (c crud[T]) put(w http.ResponseWriter, r *http.Request, p *Principal) {
	v := new(T)
	if err := readJSON(r, v); err != nil {
		c.s.fail(w, err)
		return
	}
	if id := r.PathValue("id"); id != "" && c.setID != nil {
		c.setID(v, id)
	}
	d := c.doc(v)
	mem := c.member(v)
	if p.Member != "" {
		if *mem != "" && *mem != p.Member {
			writeErr(w, 403, federation.ErrScope.Error())
			return
		}
		*mem = p.Member
	}
	if c.setID != nil && !reID.MatchString(d.DocID()) {
		writeErr(w, 422, "validation failed", "id must be lowercase letters, digits, dot, dash or underscore")
		return
	}
	if *mem != "" {
		if _, err := c.s.c.Policy.Member(r.Context(), *mem); err != nil {
			writeErr(w, 422, "validation failed", "unknown member "+*mem)
			return
		}
	}
	if old, err := getAny[T](r.Context(), c.s.c.Store, d.DocID()); err == nil && old != nil {
		if om := *c.member(old); om != *mem && !p.FederationAdmin() {
			writeErr(w, 403, federation.ErrScope.Error())
			return
		}
		d.DocMeta().CreatedAt = c.doc(old).DocMeta().CreatedAt
		if c.keep != nil {
			c.keep(old, v)
		}
	}
	if c.validate != nil {
		if err := c.validate(r.Context(), v); err != nil {
			c.s.fail(w, err)
			return
		}
	}
	if err := c.s.c.Store.Put(r.Context(), d); err != nil {
		c.s.fail(w, err)
		return
	}
	if c.changed != nil {
		c.changed()
	}
	c.s.c.Audit(r.Context(), p.Name, *mem, "save", c.entity, d.DocID(), "")
	if c.redact != nil {
		c.redact(v)
	}
	writeJSON(w, 200, v)
}

func (c crud[T]) del(w http.ResponseWriter, r *http.Request, p *Principal) {
	v, err := getAny[T](r.Context(), c.s.c.Store, r.PathValue("id"))
	if err != nil || v == nil || !p.Allows(*c.member(v)) || (*c.member(v) == "" && !p.FederationAdmin()) {
		writeErr(w, 404, "not found")
		return
	}
	if c.refs != nil {
		users, err := c.refs(r.Context(), v)
		if err != nil {
			c.s.fail(w, err)
			return
		}
		if len(users) > 0 {
			writeErr(w, 409, "in use", c.doc(v).DocID()+" is used by "+strings.Join(users, ", "))
			return
		}
	}
	if c.usedBy != nil {
		n, examples, err := referencingSubscribers(r.Context(), c.s.c.Store, *c.member(v), func(sub *model.Subscriber) bool { return c.usedBy(sub, v) })
		if err != nil {
			c.s.fail(w, err)
			return
		}
		if n > 0 {
			writeErr(w, 409, "in use", fmt.Sprintf("%s is used by %d subscriber(s), including %s; move them to another profile first",
				c.doc(v).DocID(), n, strings.Join(examples, ", ")))
			return
		}
	}
	if err := c.s.c.Store.Delete(r.Context(), c.doc(v)); err != nil {
		c.s.fail(w, err)
		return
	}
	if c.changed != nil {
		c.changed()
	}
	c.s.c.Audit(r.Context(), p.Name, *c.member(v), "delete", c.entity, c.doc(v).DocID(), "")
	writeJSON(w, 200, map[string]string{"status": "deleted"})
}

func validateIMSProfile(_ context.Context, v *model.IMSServiceProfile) error {
	var probs []string
	if v.Name == "" {
		probs = append(probs, "name is required")
	}
	seen := map[int]bool{}
	for _, f := range v.IFCs {
		if f.ServerName == "" || !strings.HasPrefix(strings.ToLower(f.ServerName), "sip:") {
			probs = append(probs, fmt.Sprintf("iFC priority %d needs a sip: application server name", f.Priority))
		}
		if seen[f.Priority] {
			probs = append(probs, fmt.Sprintf("duplicate iFC priority %d", f.Priority))
		}
		seen[f.Priority] = true
		if f.DefaultHandling != 0 && f.DefaultHandling != 1 {
			probs = append(probs, "default_handling must be 0 (continue) or 1 (terminate)")
		}
	}
	if v.XMLTemplate != "" {
		probe := &model.Subscriber{IMSI: "001010000000001", MSISDN: "10000000001"}
		if _, err := ims.RenderTemplate(v.XMLTemplate, probe); err != nil {
			probs = append(probs, "xml_template is not well-formed XML: "+err.Error())
		}
	}
	if len(probs) > 0 {
		return &federation.ValidationError{Problems: probs}
	}
	return nil
}

var reIMEI = regexp.MustCompile(`^[0-9]{8}([0-9]{6,7})?$`)

func validateEquipment(_ context.Context, v *model.Equipment) error {
	var probs []string
	if v.Regex {
		if v.IMEI == "" {
			probs = append(probs, "a regular-expression rule needs an IMEI pattern")
		} else if _, err := regexp.Compile("^(?:" + v.IMEI + ")$"); err != nil {
			probs = append(probs, "imei pattern: "+err.Error())
		}
		if v.IMSI != "" {
			if _, err := regexp.Compile("^(?:" + v.IMSI + ")$"); err != nil {
				probs = append(probs, "imsi pattern: "+err.Error())
			}
		}
	} else {
		if !reIMEI.MatchString(v.IMEI) {
			probs = append(probs, "imei must be an 8-digit TAC or a 14/15-digit IMEI")
		}
		if len(v.IMEI) == 15 {
			v.IMEI = v.IMEI[:14]
		}
		if v.IMSI != "" && !reIMSI.MatchString(v.IMSI) {
			probs = append(probs, "imsi must be 6 to 15 digits")
		}
	}
	switch v.Status {
	case "whitelisted", "blacklisted", "greylisted":
	default:
		probs = append(probs, "status must be whitelisted, blacklisted or greylisted")
	}
	if len(probs) > 0 {
		return &federation.ValidationError{Problems: probs}
	}
	return nil
}

var reIMSI = regexp.MustCompile(`^[0-9]{6,15}$`)

// --- members ------------------------------------------------------------------------

func (s *Server) listMembers(w http.ResponseWriter, r *http.Request, p *Principal) {
	members, _, err := store.List[model.Member](r.Context(), s.c.Store, store.Filter{})
	if err != nil {
		s.fail(w, err)
		return
	}
	counts, _ := s.c.Store.Counts(r.Context(), model.KindSubscriber)
	type row struct {
		*model.Member
		Subscribers int `json:"subscribers"`
	}
	out := []row{}
	for _, m := range members {
		// Every member sees the federation directory (identity and PLMNs);
		// operational detail stays within the member's own scope.
		if !p.Allows(m.ID) {
			m = &model.Member{ID: m.ID, Name: m.Name, Status: m.Status, PLMNs: m.PLMNs, Realm: m.Realm, IMSDomain: m.IMSDomain, Services: m.Services}
		}
		n := 0
		for _, c := range counts[m.ID] {
			n += c
		}
		out = append(out, row{m, n})
	}
	writeJSON(w, 200, map[string]any{"items": out, "total": len(out)})
}

func (s *Server) getMember(w http.ResponseWriter, r *http.Request, p *Principal) {
	m, err := s.c.Store.Member(r.Context(), r.PathValue("id"))
	if err != nil || !p.Allows(m.ID) {
		writeErr(w, 404, "not found")
		return
	}
	writeJSON(w, 200, m)
}

func (s *Server) putMember(w http.ResponseWriter, r *http.Request, p *Principal) {
	var m model.Member
	if err := readJSON(r, &m); err != nil {
		s.fail(w, err)
		return
	}
	if id := r.PathValue("id"); id != "" {
		m.ID = id
	}
	if m.Status == "" {
		m.Status = "onboarding"
	}
	if len(m.PLMNs) > 0 {
		if m.Realm == "" {
			m.Realm = m.PLMNs[0].EPCRealm()
		}
		if m.IMSDomain == "" {
			m.IMSDomain = m.PLMNs[0].IMSDomain()
		}
	}
	if err := federation.ValidateMember(&m); err != nil {
		s.fail(w, err)
		return
	}
	if old, err := s.c.Store.Member(r.Context(), m.ID); err == nil {
		m.CreatedAt = old.CreatedAt
	}
	if err := s.c.Store.Put(r.Context(), &m); err != nil {
		s.fail(w, err)
		return
	}
	s.c.Policy.Invalidate()
	s.c.Audit(r.Context(), p.Name, m.ID, "save", "member", m.ID, m.Status)
	writeJSON(w, 200, m)
}

func (s *Server) deleteMember(w http.ResponseWriter, r *http.Request, p *Principal) {
	m, err := s.c.Store.Member(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, 404, "not found")
		return
	}
	if _, n, _ := store.List[model.Subscriber](r.Context(), s.c.Store, store.Filter{Member: m.ID, Limit: 1}); n > 0 {
		writeErr(w, 409, fmt.Sprintf("member still has %d subscribers", n))
		return
	}
	if err := s.c.Store.Delete(r.Context(), m); err != nil {
		s.fail(w, err)
		return
	}
	s.c.Policy.Invalidate()
	s.c.Audit(r.Context(), p.Name, m.ID, "delete", "member", m.ID, "")
	writeJSON(w, 200, map[string]string{"status": "deleted"})
}

func (s *Server) resetMember(w http.ResponseWriter, r *http.Request, p *Principal) {
	id := r.PathValue("id")
	if !p.Allows(id) {
		writeErr(w, 404, "not found")
		return
	}
	n, err := s.c.S6a.Reset(r.Context(), id)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.c.Audit(r.Context(), p.Name, id, "reset", "member", id, fmt.Sprintf("RSR sent to %d nodes", n))
	writeJSON(w, 200, map[string]int{"nodes_notified": n})
}

// --- roaming --------------------------------------------------------------------------

func (s *Server) listRoaming(w http.ResponseWriter, r *http.Request, p *Principal) {
	all, _, err := store.List[model.RoamingAgreement](r.Context(), s.c.Store, store.Filter{})
	if err != nil {
		s.fail(w, err)
		return
	}
	out := []*model.RoamingAgreement{}
	for _, a := range all {
		if p.Allows(a.HomeMember) || p.Allows(a.VisitedMember) {
			out = append(out, a)
		}
	}
	writeJSON(w, 200, map[string]any{"items": out, "total": len(out)})
}

func (s *Server) putRoaming(w http.ResponseWriter, r *http.Request, p *Principal) {
	var a model.RoamingAgreement
	if err := readJSON(r, &a); err != nil {
		s.fail(w, err)
		return
	}
	if id := r.PathValue("id"); id != "" {
		a.ID = id
	}
	if a.ID == "" {
		a.ID = a.HomeMember + "-" + a.VisitedMember
	}
	var probs []string
	if !reID.MatchString(a.ID) {
		probs = append(probs, "id must be lowercase letters, digits, dot, dash or underscore")
	}
	if _, err := s.c.Policy.Member(r.Context(), a.HomeMember); err != nil {
		probs = append(probs, "unknown home member")
	}
	if a.VisitedMember != "" {
		if _, err := s.c.Policy.Member(r.Context(), a.VisitedMember); err != nil {
			probs = append(probs, "unknown visited member")
		}
		if a.VisitedMember == a.HomeMember {
			probs = append(probs, "home and visited member must differ")
		}
	} else if len(a.VisitedPLMNs) == 0 {
		probs = append(probs, "visited_member or visited_plmns is required")
	}
	switch a.Status {
	case "", "proposed", "testing", "active", "suspended":
	default:
		probs = append(probs, "status must be proposed, testing, active or suspended")
	}
	if len(probs) > 0 {
		writeErr(w, 422, "validation failed", probs...)
		return
	}
	if a.Status == "" {
		a.Status = "proposed"
	}
	old, err := store.Get[model.RoamingAgreement](r.Context(), s.c.Store, a.ID)
	if !p.FederationAdmin() {
		// Members may propose agreements for their own subscribers; promotion
		// to testing/active follows federation validation.
		if a.HomeMember != p.Member || (err == nil && old.HomeMember != p.Member) {
			writeErr(w, 403, federation.ErrScope.Error())
			return
		}
		prev := "proposed"
		if err == nil {
			prev = old.Status
		}
		if a.Status != prev && a.Status != "suspended" && a.Status != "proposed" {
			writeErr(w, 403, "only the federation operator can move an agreement to "+a.Status)
			return
		}
	}
	if err == nil {
		a.CreatedAt = old.CreatedAt
	}
	if err := s.c.Store.Put(r.Context(), &a); err != nil {
		s.fail(w, err)
		return
	}
	s.c.Policy.Invalidate()
	s.c.Audit(r.Context(), p.Name, a.HomeMember, "save", "roaming", a.ID, a.Status)
	writeJSON(w, 200, a)
}

func (s *Server) deleteRoaming(w http.ResponseWriter, r *http.Request, p *Principal) {
	a, err := store.Get[model.RoamingAgreement](r.Context(), s.c.Store, r.PathValue("id"))
	if err != nil || !p.Allows(a.HomeMember) {
		writeErr(w, 404, "not found")
		return
	}
	if err := s.c.Store.Delete(r.Context(), a); err != nil {
		s.fail(w, err)
		return
	}
	s.c.Policy.Invalidate()
	s.c.Audit(r.Context(), p.Name, a.HomeMember, "delete", "roaming", a.ID, "")
	writeJSON(w, 200, map[string]string{"status": "deleted"})
}

func (s *Server) checkRoaming(w http.ResponseWriter, r *http.Request, p *Principal) {
	var body struct {
		IMSI        string `json:"imsi"`
		VisitedPLMN string `json:"visited_plmn"`
		Service     string `json:"service"`
	}
	if err := readJSON(r, &body); err != nil {
		s.fail(w, err)
		return
	}
	sub, err := s.c.Store.Subscriber(r.Context(), body.IMSI)
	if err != nil || !p.Allows(sub.MemberID) {
		writeErr(w, 404, "subscriber not found")
		return
	}
	mem, err := s.c.Policy.Member(r.Context(), sub.MemberID)
	if err != nil {
		s.fail(w, err)
		return
	}
	svc := federation.Service(body.Service)
	if svc == "" {
		svc = federation.ServiceData
	}
	writeJSON(w, 200, s.c.Policy.CheckAccess(r.Context(), sub, mem, strings.ReplaceAll(body.VisitedPLMN, "-", ""), svc))
}

// --- numbering ------------------------------------------------------------------------

func (s *Server) numbering(w http.ResponseWriter, r *http.Request, p *Principal) {
	keys, err := s.c.Store.Keys(r.Context(), "msisdn")
	if err != nil {
		s.fail(w, err)
		return
	}
	type rangeRow struct {
		model.NumberRange
		Member      string  `json:"member_id"`
		MemberName  string  `json:"member_name"`
		Size        int64   `json:"size"`
		Used        int     `json:"used"`
		Utilisation float64 `json:"utilisation"`
	}
	var rows []rangeRow
	outside := 0
	inRange := map[string]bool{}
	for _, m := range s.c.Policy.Members(r.Context()) {
		if !p.Allows(m.ID) {
			continue
		}
		for _, nr := range m.NumberRanges {
			row := rangeRow{NumberRange: nr, Member: m.ID, MemberName: m.Name, Size: nr.Size()}
			for k := range keys {
				if nr.Contains(k) {
					row.Used++
					inRange[k] = true
				}
			}
			if row.Size > 0 {
				row.Utilisation = float64(row.Used) / float64(row.Size)
			}
			rows = append(rows, row)
		}
	}
	if p.Member == "" {
		outside = len(keys) - len(inRange)
	}
	writeJSON(w, 200, map[string]any{"ranges": nz(rows), "numbers_outside_ranges": outside})
}

// --- equipment ------------------------------------------------------------------------

func (s *Server) deleteEquipment(w http.ResponseWriter, r *http.Request, p *Principal) {
	member, imei, imsi := r.URL.Query().Get("member"), r.URL.Query().Get("imei"), r.URL.Query().Get("imsi")
	if !p.Allows(member) || member == "" && !p.FederationAdmin() {
		writeErr(w, 404, "not found")
		return
	}
	id := member + "/" + imei
	if imsi != "" {
		id += "@" + imsi
	}
	e, err := store.Get[model.Equipment](r.Context(), s.c.Store, id)
	if err != nil {
		writeErr(w, 404, "not found")
		return
	}
	if err := s.c.Store.Delete(r.Context(), e); err != nil {
		s.fail(w, err)
		return
	}
	s.c.InvalidateEIR()
	s.c.Audit(r.Context(), p.Name, member, "delete", "equipment", e.DocID(), "")
	writeJSON(w, 200, map[string]string{"status": "deleted"})
}

func (s *Server) checkEquipment(w http.ResponseWriter, r *http.Request, p *Principal) {
	member := r.URL.Query().Get("member")
	if p.Member != "" {
		member = p.Member
	}
	q := r.URL.Query()
	writeJSON(w, 200, map[string]string{"imei": q.Get("imei"), "imsi": q.Get("imsi"),
		"status": s.c.EquipmentStatus(r.Context(), member, q.Get("imei"), q.Get("imsi"))})
}

// --- diameter -------------------------------------------------------------------------

func (s *Server) peers(w http.ResponseWriter, r *http.Request, p *Principal) {
	host, realm := s.c.Node.Identity()
	var apps []string
	for _, a := range s.c.Node.Apps() {
		apps = append(apps, diameter.AppName(a.ID))
	}
	writeJSON(w, 200, map[string]any{"origin_host": host, "origin_realm": realm, "applications": apps,
		"load": s.c.Node.Load(), "peers": nz(s.c.Node.Peers())})
}

func (s *Server) disconnectPeer(w http.ResponseWriter, r *http.Request, p *Principal) {
	n := s.c.Node.Disconnect(r.PathValue("host"), diameter.DisconnectRebooting)
	s.c.Audit(r.Context(), p.Name, "", "disconnect", "diameter_peer", r.PathValue("host"), "")
	writeJSON(w, 200, map[string]int{"connections_closed": n})
}

func (s *Server) traceQuery(w http.ResponseWriter, r *http.Request, p *Principal) {
	q := r.URL.Query()
	entries := s.c.Trace.Query(q.Get("user"), q.Get("peer"), q.Get("command"), queryInt(r, "limit", 200))
	if p.Member != "" {
		// Member-scoped principals only see their own subscribers' messages.
		kept := entries[:0]
		for _, e := range entries {
			if m := s.c.Policy.MemberForIMSI(r.Context(), strings.SplitN(e.User, "@", 2)[0]); m != nil && m.ID == p.Member {
				kept = append(kept, e)
			}
		}
		entries = kept
	}
	writeJSON(w, 200, map[string]any{"enabled": s.c.Trace.Enabled(), "entries": nz(entries)})
}

func (s *Server) traceToggle(w http.ResponseWriter, r *http.Request, p *Principal) {
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := readJSON(r, &body); err != nil {
		s.fail(w, err)
		return
	}
	s.c.Trace.SetEnabled(body.Enabled)
	writeJSON(w, 200, body)
}

func (s *Server) dictionary(w http.ResponseWriter, r *http.Request, p *Principal) {
	type entry struct {
		Code   uint32 `json:"code"`
		Vendor uint32 `json:"vendor"`
		Name   string `json:"name"`
		Type   string `json:"type"`
	}
	var out []entry
	for _, d := range diameter.Defs() {
		out = append(out, entry{d.Code, d.Vendor, d.Name, d.Type.String()})
	}
	writeJSON(w, 200, out)
}

// --- replication, audit, system -------------------------------------------------------

func (s *Server) replicationStatus(w http.ResponseWriter, r *http.Request, p *Principal) {
	head, _ := s.c.Store.LastSeq(r.Context())
	resp := map[string]any{"site": s.c.Cfg.Site, "enabled": s.repl != nil && s.repl.Enabled(), "journal_head": head,
		"ind_base": s.c.Cfg.Auth.IndBase, "ind_count": s.c.Cfg.Auth.IndCount, "ind_bits": s.c.Cfg.Auth.IndBits}
	if s.repl != nil {
		resp["peers"] = s.repl.Status()
	} else {
		resp["peers"] = []any{}
	}
	writeJSON(w, 200, resp)
}

func (s *Server) audit(w http.ResponseWriter, r *http.Request, p *Principal) {
	member := r.URL.Query().Get("member")
	if p.Member != "" {
		member = p.Member
	}
	entries, err := s.c.Store.AuditLog(r.Context(), member, queryInt(r, "limit", 200), int64(queryInt(r, "before", 0)))
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"items": nz(entries)})
}

func (s *Server) system(w http.ResponseWriter, r *http.Request, p *Principal) {
	host, realm := s.c.Node.Identity()
	var apps []string
	for _, a := range s.c.Node.Apps() {
		apps = append(apps, diameter.AppName(a.ID))
	}
	writeJSON(w, 200, map[string]any{
		"product": s.c.Cfg.Diameter.ProductName, "version": s.c.Version, "site": s.c.Cfg.Site,
		"started": s.c.Started, "uptime_seconds": int(time.Since(s.c.Started).Seconds()),
		"origin_host": host, "origin_realm": realm, "applications": apps,
		"database": s.c.Store.Driver(), "federation": s.c.Policy.Config(), "auth": s.c.Cfg.Auth,
		"access_restrictions": s6a.AccessRestrictionNames(), "eir_unknown_status": s.c.Cfg.EIR.UnknownStatus,
	})
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request, p *Principal) {
	ctx := r.Context()
	subs, _ := s.c.Store.Counts(ctx, model.KindSubscriber)
	eps, _ := s.c.Store.Counts(ctx, model.KindEPSState)
	imsC, _ := s.c.Store.Counts(ctx, model.KindIMSState)
	type mrow struct {
		ID            string         `json:"id"`
		Name          string         `json:"name"`
		Status        string         `json:"status"`
		PLMNs         []model.PLMN   `json:"plmns"`
		Subscribers   int            `json:"subscribers"`
		Attached      int            `json:"attached"`
		IMSRegistered int            `json:"ims_registered"`
		Services      model.Services `json:"services"`
	}
	var rows []mrow
	tot := map[string]int{}
	for _, m := range s.c.Policy.Members(ctx) {
		if !p.Allows(m.ID) {
			continue
		}
		row := mrow{ID: m.ID, Name: m.Name, Status: m.Status, PLMNs: m.PLMNs, Services: m.Services,
			Attached: eps[m.ID]["attached"], IMSRegistered: imsC[m.ID]["registered"]}
		for _, n := range subs[m.ID] {
			row.Subscribers += n
		}
		tot["subscribers"] += row.Subscribers
		tot["attached"] += row.Attached
		tot["ims_registered"] += row.IMSRegistered
		rows = append(rows, row)
		if s.c.Metrics != nil {
			for st, n := range subs[m.ID] {
				s.c.Metrics.Subscribers.WithLabelValues(m.ID, st).Set(float64(n))
			}
			s.c.Metrics.Attached.WithLabelValues(m.ID).Set(float64(row.Attached))
			s.c.Metrics.IMSRegistered.WithLabelValues(m.ID).Set(float64(row.IMSRegistered))
		}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Subscribers > rows[j].Subscribers })
	tot["members"] = len(rows)
	agreements, _, _ := store.List[model.RoamingAgreement](ctx, s.c.Store, store.Filter{})
	active := 0
	for _, a := range agreements {
		if a.Status == "active" && (p.Allows(a.HomeMember) || p.Allows(a.VisitedMember)) {
			active++
		}
	}
	tot["roaming_agreements"] = active
	peers := s.c.Node.Peers()
	open := 0
	for _, pi := range peers {
		if pi.State == "open" {
			open++
		}
	}
	member := ""
	if p.Member != "" {
		member = p.Member
	}
	events, _ := s.c.Store.AuditLog(ctx, member, 8, 0)
	var repl any = []any{}
	if s.repl != nil {
		repl = s.repl.Status()
	}
	writeJSON(w, 200, map[string]any{
		"site": s.c.Cfg.Site, "version": s.c.Version, "uptime_seconds": int(time.Since(s.c.Started).Seconds()),
		"totals": tot, "members": nz(rows), "series": s.c.Metrics.Series.Snapshot(),
		"diameter":    map[string]any{"peers": len(peers), "open": open, "load": s.c.Node.Load()},
		"replication": repl, "events": nz(events),
	})
}

// --- users and API keys ------------------------------------------------------------------

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request, p *Principal) {
	f := store.Filter{}
	if p.Member != "" {
		f.Member = p.Member
	}
	users, _, err := store.List[model.User](r.Context(), s.c.Store, f)
	if err != nil {
		s.fail(w, err)
		return
	}
	for _, u := range users {
		u.PasswordHash = ""
	}
	writeJSON(w, 200, map[string]any{"items": nz(users)})
}

func (s *Server) putUser(w http.ResponseWriter, r *http.Request, p *Principal) {
	var body struct {
		model.User
		Password string `json:"password,omitempty"`
	}
	if err := readJSON(r, &body); err != nil {
		s.fail(w, err)
		return
	}
	u := body.User
	if n := r.PathValue("username"); n != "" {
		u.Username = n
	}
	if p.Member != "" {
		u.MemberID = p.Member
	}
	if !regexp.MustCompile(`^[a-zA-Z0-9._@-]{2,64}$`).MatchString(u.Username) {
		writeErr(w, 422, "validation failed", "username must be 2-64 characters")
		return
	}
	if !slices.Contains([]string{model.RoleAdmin, model.RoleOperator, model.RoleViewer}, u.Role) {
		writeErr(w, 422, "validation failed", "role must be admin, operator or viewer")
		return
	}
	old, err := store.Get[model.User](r.Context(), s.c.Store, u.Username)
	if err == nil {
		if !p.Allows(old.MemberID) {
			writeErr(w, 403, federation.ErrScope.Error())
			return
		}
		u.CreatedAt, u.PasswordHash, u.LastLogin = old.CreatedAt, old.PasswordHash, old.LastLogin
	}
	if body.Password != "" {
		if len(body.Password) < 10 {
			writeErr(w, 422, "validation failed", "password must be at least 10 characters")
			return
		}
		h, err := secret.HashPassword(body.Password)
		if err != nil {
			s.fail(w, err)
			return
		}
		u.PasswordHash = h
	}
	if u.PasswordHash == "" {
		writeErr(w, 422, "validation failed", "password is required for new users")
		return
	}
	if err := s.c.Store.Put(r.Context(), &u); err != nil {
		s.fail(w, err)
		return
	}
	s.c.Audit(r.Context(), p.Name, u.MemberID, "save", "user", u.Username, u.Role)
	u.PasswordHash = ""
	writeJSON(w, 200, u)
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request, p *Principal) {
	u, err := store.Get[model.User](r.Context(), s.c.Store, r.PathValue("username"))
	if err != nil || !p.Allows(u.MemberID) {
		writeErr(w, 404, "not found")
		return
	}
	if u.Username == p.Name {
		writeErr(w, 409, "you cannot delete your own account")
		return
	}
	if err := s.c.Store.Delete(r.Context(), u); err != nil {
		s.fail(w, err)
		return
	}
	s.c.Audit(r.Context(), p.Name, u.MemberID, "delete", "user", u.Username, "")
	writeJSON(w, 200, map[string]string{"status": "deleted"})
}

func (s *Server) listKeys(w http.ResponseWriter, r *http.Request, p *Principal) {
	f := store.Filter{}
	if p.Member != "" {
		f.Member = p.Member
	}
	keys, _, err := store.List[model.APIKey](r.Context(), s.c.Store, f)
	if err != nil {
		s.fail(w, err)
		return
	}
	for _, k := range keys {
		k.Hash = ""
	}
	writeJSON(w, 200, map[string]any{"items": nz(keys)})
}

func (s *Server) createKey(w http.ResponseWriter, r *http.Request, p *Principal) {
	var body struct {
		Name     string `json:"name"`
		Role     string `json:"role"`
		MemberID string `json:"member_id"`
	}
	if err := readJSON(r, &body); err != nil {
		s.fail(w, err)
		return
	}
	if p.Member != "" {
		body.MemberID = p.Member
	}
	if body.Name == "" || !slices.Contains([]string{model.RoleAdmin, model.RoleOperator, model.RoleViewer}, body.Role) {
		writeErr(w, 422, "validation failed", "name and a valid role are required")
		return
	}
	tok, hash := secret.NewToken("hyp_")
	k := &model.APIKey{ID: secret.RandomHex(8), Name: body.Name, Role: body.Role, MemberID: body.MemberID, Hash: hash, Prefix: tok[:12]}
	if err := s.c.Store.Put(r.Context(), k); err != nil {
		s.fail(w, err)
		return
	}
	s.c.Audit(r.Context(), p.Name, k.MemberID, "create", "api_key", k.ID, k.Name)
	k.Hash = ""
	writeJSON(w, 201, map[string]any{"key": k, "token": tok})
}

func (s *Server) deleteKey(w http.ResponseWriter, r *http.Request, p *Principal) {
	k, err := store.Get[model.APIKey](r.Context(), s.c.Store, r.PathValue("id"))
	if err != nil || !p.Allows(k.MemberID) {
		writeErr(w, 404, "not found")
		return
	}
	if err := s.c.Store.Delete(r.Context(), k); err != nil {
		s.fail(w, err)
		return
	}
	s.c.Audit(r.Context(), p.Name, k.MemberID, "delete", "api_key", k.ID, k.Name)
	writeJSON(w, 200, map[string]string{"status": "deleted"})
}
