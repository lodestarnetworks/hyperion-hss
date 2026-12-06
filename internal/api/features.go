package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/events"
	"lodestarnetworks.co.uk/hyperion/internal/federation"
	"lodestarnetworks.co.uk/hyperion/internal/model"
	"lodestarnetworks.co.uk/hyperion/internal/pcrf"
	"lodestarnetworks.co.uk/hyperion/internal/store"
)

// UsageService restores throttled policy sessions after a manual reset.
type UsageService interface {
	RestoreSessions(ctx context.Context, imsi string) int
}

func invalid(problems ...string) error { return &federation.ValidationError{Problems: problems} }

func checkURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return invalid("url must be an http or https URL")
	}
	return nil
}

var ussdHandlers = []string{"own-msisdn", "own-imsi", "own-info", "echo"}

func validateUSSDRoute(_ context.Context, v *model.USSDRoute) error {
	var p []string
	if v.Prefix == "" || strings.Trim(v.Prefix, "0123456789*#") != "" {
		p = append(p, "prefix must use digits, * and #")
	}
	switch v.Action {
	case model.USSDInternal:
		if !slices.Contains(ussdHandlers, v.Handler) {
			p = append(p, "handler must be one of "+strings.Join(ussdHandlers, ", "))
		}
	case model.USSDEUSE:
		if strings.TrimSpace(v.EUSE) == "" {
			p = append(p, "euse must name the IPA unit of the USSD entity")
		}
	case model.USSDHTTP:
		if err := checkURL(v.URL); err != nil {
			p = append(p, "url must be an http or https URL")
		}
	default:
		p = append(p, "action must be internal, euse or http")
	}
	if v.TimeoutMS < 0 || v.TimeoutMS > 15000 {
		p = append(p, "timeout_ms must be between 0 and 15000")
	}
	if len(p) > 0 {
		return invalid(p...)
	}
	return nil
}

func validateWebhook(_ context.Context, v *model.Webhook) error {
	var p []string
	if strings.TrimSpace(v.Name) == "" {
		p = append(p, "name is required")
	}
	if err := checkURL(v.URL); err != nil {
		p = append(p, "url must be an http or https URL")
	}
	if len(v.Events) == 0 {
		p = append(p, "choose at least one event")
	}
	for _, e := range v.Events {
		if e != "*" && !slices.Contains(events.Types, e) && !(strings.HasSuffix(e, ".*") && len(e) > 2) {
			p = append(p, "unknown event "+e)
		}
	}
	if len(p) > 0 {
		return invalid(p...)
	}
	return nil
}

func validateUsagePolicy(_ context.Context, v *model.UsagePolicy) error {
	var p []string
	if v.MemberID == "" {
		p = append(p, "member_id is required")
	}
	if strings.TrimSpace(v.Name) == "" {
		p = append(p, "name is required")
	}
	if !slices.Contains([]string{model.PeriodDaily, model.PeriodWeekly, model.PeriodMonthly}, v.Period) {
		p = append(p, "period must be daily, weekly or monthly")
	}
	if v.QuotaBytes == 0 {
		p = append(p, "quota_bytes must be greater than zero")
	}
	if !v.Block && (v.ThrottleDL == 0 || v.ThrottleUL == 0) {
		p = append(p, "throttle_ul and throttle_dl are required unless the policy blocks")
	}
	if v.Period == model.PeriodMonthly && (v.ResetDay < 0 || v.ResetDay > 28) {
		p = append(p, "reset_day must be between 1 and 28")
	}
	if len(p) > 0 {
		return invalid(p...)
	}
	return nil
}

func (s *Server) featureRoutes(a func(string, string, handler)) {
	ussd := crud[model.USSDRoute]{s: s, entity: "ussd_route", validate: validateUSSDRoute,
		setID: func(v *model.USSDRoute, id string) { v.ID = id }, member: func(v *model.USSDRoute) *string { return &v.MemberID },
		redact: func(v *model.USSDRoute) { v.SecretSet, v.Secret = v.Secret != "", "" },
		keep: func(old, v *model.USSDRoute) {
			if v.Secret == "" {
				v.Secret = old.Secret
			}
		}}
	a("GET /api/v1/ussd-routes", "read", ussd.list)
	a("POST /api/v1/ussd-routes", "write", ussd.put)
	a("GET /api/v1/ussd-routes/{id}", "read", ussd.get)
	a("PUT /api/v1/ussd-routes/{id}", "write", ussd.put)
	a("DELETE /api/v1/ussd-routes/{id}", "write", ussd.del)

	hooks := crud[model.Webhook]{s: s, entity: "webhook", validate: validateWebhook,
		setID: func(v *model.Webhook, id string) { v.ID = id }, member: func(v *model.Webhook) *string { return &v.MemberID },
		redact: func(v *model.Webhook) { v.SecretSet, v.Secret = v.Secret != "", "" },
		keep: func(old, v *model.Webhook) {
			if v.Secret == "" {
				v.Secret = old.Secret
			}
		},
		changed: func() {
			if s.Bus != nil {
				s.Bus.Invalidate()
			}
		}}
	a("GET /api/v1/webhooks", "admin", hooks.list)
	a("POST /api/v1/webhooks", "admin", hooks.put)
	a("GET /api/v1/webhooks/{id}", "admin", hooks.get)
	a("PUT /api/v1/webhooks/{id}", "admin", hooks.put)
	a("DELETE /api/v1/webhooks/{id}", "admin", hooks.del)
	a("POST /api/v1/webhooks/{id}/test", "admin", s.testWebhook)
	a("GET /api/v1/webhooks/{id}/deliveries", "admin", s.webhookDeliveries)

	usage := crud[model.UsagePolicy]{s: s, entity: "usage_policy", validate: validateUsagePolicy,
		setID: func(v *model.UsagePolicy, id string) { v.ID = id }, member: func(v *model.UsagePolicy) *string { return &v.MemberID },
		usedBy: func(sub *model.Subscriber, v *model.UsagePolicy) bool { return sub.UsagePolicy == v.ID }}
	a("GET /api/v1/usage-policies", "read", usage.list)
	a("POST /api/v1/usage-policies", "write", usage.put)
	a("GET /api/v1/usage-policies/{id}", "read", usage.get)
	a("PUT /api/v1/usage-policies/{id}", "write", usage.put)
	a("DELETE /api/v1/usage-policies/{id}", "write", usage.del)

	a("GET /api/v1/subscribers/{imsi}/usage", "read", s.subscriberUsage)
	a("POST /api/v1/subscribers/{imsi}/usage/reset", "write", s.resetUsage)

	a("GET /api/v1/events", "read", s.listEvents)
	a("GET /api/v1/events/types", "read", func(w http.ResponseWriter, r *http.Request, p *Principal) {
		writeJSON(w, 200, map[string]any{"items": events.Types})
	})
	a("GET /api/v1/events/stream", "read", s.eventStream)
	a("GET /api/v1/subscribers/{imsi}/events", "read", s.subscriberEvents)
}

func (s *Server) listEvents(w http.ResponseWriter, r *http.Request, p *Principal) {
	q := r.URL.Query()
	f := store.EventFilter{IMSI: q.Get("imsi"), Type: q.Get("type"), Member: q.Get("member"),
		Before: int64(queryInt(r, "before", 0)), Limit: queryInt(r, "limit", 100)}
	if p.Member != "" {
		f.Member = p.Member
	}
	evs, err := s.c.Store.Events(r.Context(), f)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"items": evs})
}

func (s *Server) subscriberEvents(w http.ResponseWriter, r *http.Request, p *Principal) {
	sub, err := s.scopedSubscriber(r, p)
	if err != nil {
		s.fail(w, err)
		return
	}
	evs, err := s.c.Store.Events(r.Context(), store.EventFilter{IMSI: sub.IMSI, Type: r.URL.Query().Get("type"),
		Before: int64(queryInt(r, "before", 0)), Limit: queryInt(r, "limit", 100)})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"items": evs})
}

// eventStream serves live events as Server-Sent Events.
func (s *Server) eventStream(w http.ResponseWriter, r *http.Request, p *Principal) {
	if s.Bus == nil {
		writeErr(w, 503, "event stream unavailable")
		return
	}
	imsi := r.URL.Query().Get("imsi")
	if imsi != "" {
		sub, err := s.c.Store.Subscriber(r.Context(), imsi)
		if err != nil || !p.Allows(sub.MemberID) {
			writeErr(w, 404, "not found")
			return
		}
	}
	var members []string
	if p.Member != "" {
		members = []string{p.Member}
	}
	l, stop := s.Bus.Listen(members, imsi)
	defer stop()
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	fmt.Fprint(w, ": connected\n\n")
	_ = rc.Flush()
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	done := s.streamsDone()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-done:
			return
		case e := <-l.C:
			b, _ := json.Marshal(e)
			if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", e.Type, b); err != nil {
				return
			}
			_ = rc.Flush()
		case <-t.C:
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
				return
			}
			_ = rc.Flush()
		}
	}
}

func (s *Server) scopedWebhook(r *http.Request, p *Principal) (*model.Webhook, error) {
	h, err := store.Get[model.Webhook](r.Context(), s.c.Store, r.PathValue("id"))
	if err != nil || !p.Allows(h.MemberID) || h.MemberID == "" && !p.FederationAdmin() {
		return nil, store.ErrNotFound
	}
	return h, nil
}

func (s *Server) testWebhook(w http.ResponseWriter, r *http.Request, p *Principal) {
	h, err := s.scopedWebhook(r, p)
	if err != nil {
		writeErr(w, 404, "not found")
		return
	}
	if s.Bus == nil {
		writeErr(w, 503, "events unavailable")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	writeJSON(w, 200, s.Bus.Test(ctx, h))
}

func (s *Server) webhookDeliveries(w http.ResponseWriter, r *http.Request, p *Principal) {
	h, err := s.scopedWebhook(r, p)
	if err != nil {
		writeErr(w, 404, "not found")
		return
	}
	var items []events.Delivery
	if s.Bus != nil {
		items = s.Bus.Deliveries(h.ID)
	}
	writeJSON(w, 200, map[string]any{"items": nz(items)})
}

func (s *Server) subscriberUsage(w http.ResponseWriter, r *http.Request, p *Principal) {
	sub, err := s.scopedSubscriber(r, p)
	if err != nil {
		s.fail(w, err)
		return
	}
	if sub.UsagePolicy == "" {
		writeJSON(w, 200, map[string]any{"policy": nil})
		return
	}
	pol, err := store.Get[model.UsagePolicy](r.Context(), s.c.Store, sub.UsagePolicy)
	if err != nil {
		writeJSON(w, 200, map[string]any{"policy": nil})
		return
	}
	st, err := pcrf.Usage(r.Context(), s.c.Store, sub, pol)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, 200, st)
}

func (s *Server) resetUsage(w http.ResponseWriter, r *http.Request, p *Principal) {
	sub, err := s.scopedSubscriber(r, p)
	if err != nil {
		s.fail(w, err)
		return
	}
	if err := pcrf.ResetUsage(r.Context(), s.c.Store, sub); err != nil {
		s.fail(w, err)
		return
	}
	restored := 0
	if s.Usage != nil {
		restored = s.Usage.RestoreSessions(r.Context(), sub.IMSI)
	}
	s.c.Audit(r.Context(), p.Name, sub.MemberID, "reset_usage", "subscriber", sub.IMSI, "")
	writeJSON(w, 200, map[string]any{"restored_sessions": restored})
}
