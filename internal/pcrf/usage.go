package pcrf

import (
	"context"
	"sync"
	"time"

	d "lodestarnetworks.co.uk/hyperion/internal/diameter"
	"lodestarnetworks.co.uk/hyperion/internal/model"
	"lodestarnetworks.co.uk/hyperion/internal/store"
)

// Usage monitoring constants (TS 29.212).
const (
	eventUsageReport      = 33 // Event-Trigger USAGE_REPORT
	monitoringSessionLvl  = 0  // Usage-Monitoring-Level SESSION_LEVEL
	releaseUESubscription = 1  // Session-Release-Cause UE_SUBSCRIPTION_REASON
	minGrant              = 5 << 20
)

var usageMu sync.Mutex

// UsageStatus summarises a subscriber's consumption in the current period.
type UsageStatus struct {
	Policy      *model.UsagePolicy `json:"policy"`
	PeriodStart time.Time          `json:"period_start"`
	PeriodEnd   time.Time          `json:"period_end"`
	Used        uint64             `json:"used"`
	Quota       uint64             `json:"quota"`
	Remaining   uint64             `json:"remaining"`
	Exhausted   bool               `json:"exhausted"`
	Sites       map[string]uint64  `json:"sites"`
}

// monitoringKey names the session-level monitoring of a policy.
func monitoringKey(pol *model.UsagePolicy) string { return "hyperion-" + pol.ID }

// policyFor returns the enabled fair usage policy covering apn.
func policyFor(ctx context.Context, st *store.Store, sub *model.Subscriber, apn string) *model.UsagePolicy {
	if sub == nil || sub.UsagePolicy == "" {
		return nil
	}
	pol, err := store.Get[model.UsagePolicy](ctx, st, sub.UsagePolicy)
	if err != nil || !pol.Enabled || pol.MemberID != sub.MemberID || !pol.Counts(apn) {
		return nil
	}
	return pol
}

// Usage adds up every site's count for the current period.
func Usage(ctx context.Context, st *store.Store, sub *model.Subscriber, pol *model.UsagePolicy) (*UsageStatus, error) {
	now := time.Now()
	start := pol.PeriodStart(now)
	u := &UsageStatus{Policy: pol, PeriodStart: start, PeriodEnd: pol.NextPeriod(now), Quota: pol.QuotaBytes, Sites: map[string]uint64{}}
	docs, _, err := store.List[model.Usage](ctx, st, store.Filter{Member: sub.MemberID, Search: sub.IMSI})
	if err != nil {
		return nil, err
	}
	for _, doc := range docs {
		if doc.IMSI == sub.IMSI && doc.Policy == pol.ID && doc.PeriodStart.Equal(start) {
			u.Used += doc.Bytes
			u.Sites[doc.Site] = doc.Bytes
		}
	}
	if u.Used >= u.Quota {
		u.Exhausted = true
	} else {
		u.Remaining = u.Quota - u.Used
	}
	return u, nil
}

// addUsage adds bytes to this site's counter.
func (p *PCRF) addUsage(ctx context.Context, sub *model.Subscriber, pol *model.UsagePolicy, n uint64) {
	if n == 0 {
		return
	}
	usageMu.Lock()
	defer usageMu.Unlock()
	site := p.c.Store.Site()
	start := pol.PeriodStart(time.Now())
	id := sub.IMSI + "|" + site
	u, err := store.Get[model.Usage](ctx, p.c.Store, id)
	if err != nil {
		u = &model.Usage{ID: id}
	}
	if u.Policy != pol.ID || !u.PeriodStart.Equal(start) {
		u.Bytes = 0
	}
	u.IMSI, u.MemberID, u.Site, u.Policy, u.PeriodStart = sub.IMSI, sub.MemberID, site, pol.ID, start
	u.Bytes += n
	if err := p.c.Store.Put(ctx, u); err != nil {
		p.c.Log.Warn("usage counter not stored", "imsi", sub.IMSI, "err", err)
	}
}

// ResetUsage zeroes every site's counter for the current period.
func ResetUsage(ctx context.Context, st *store.Store, sub *model.Subscriber) error {
	usageMu.Lock()
	defer usageMu.Unlock()
	docs, _, err := store.List[model.Usage](ctx, st, store.Filter{Member: sub.MemberID, Search: sub.IMSI})
	if err != nil {
		return err
	}
	for _, doc := range docs {
		if doc.IMSI == sub.IMSI && doc.Bytes > 0 {
			doc.Bytes = 0
			if err := st.Put(ctx, doc); err != nil {
				return err
			}
		}
	}
	return nil
}

// grant is the next usage threshold: a slice of the allowance, so several
// sessions and sites cannot overshoot it by much.
func grant(pol *model.UsagePolicy, remaining uint64) uint64 {
	g := max(pol.QuotaBytes/20, minGrant)
	return min(g, remaining)
}

func usageInfo(pol *model.UsagePolicy, threshold uint64) *d.AVP {
	return d.UsageMonitoringInformation.Group(d.MonitoringKey.Str(monitoringKey(pol)),
		d.GrantedServiceUnit.Group(d.CCTotalOctets.U64(threshold)), d.UsageMonitoringLevel.U32(monitoringSessionLvl))
}

func ambr(ul, dl uint64) *d.AVP {
	return d.QoSInformation.Group(d.APNAggregateMaxBitrateUL.U32(clamp(ul)), d.APNAggregateMaxBitrateDL.U32(clamp(dl)))
}

// reportedUsage sums Used-Service-Unit octets of the policy's monitoring key.
func reportedUsage(req *d.Message, pol *model.UsagePolicy) uint64 {
	var n uint64
	for _, umi := range req.FindAll(d.UsageMonitoringInformation) {
		if k := umi.Child(d.MonitoringKey); k == nil || k.String() != monitoringKey(pol) {
			continue
		}
		for _, used := range umi.ChildrenOf(d.UsedServiceUnit) {
			if t := used.Child(d.CCTotalOctets); t != nil {
				n += t.Uint64()
			} else {
				var in, out uint64
				if v := used.Child(d.CCInputOctets); v != nil {
					in = v.Uint64()
				}
				if v := used.Child(d.CCOutputOctets); v != nil {
					out = v.Uint64()
				}
				n += in + out
			}
		}
	}
	return n
}

// usageInitial decides the session's start: monitoring with a threshold,
// throttled, or refused. It returns AVPs for the CCA-I and whether the
// session may proceed.
func (p *PCRF) usageInitial(ctx context.Context, sub *model.Subscriber, sess *model.PolicySession, prof *model.APNProfile) ([]*d.AVP, bool) {
	pol := policyFor(ctx, p.c.Store, sub, prof.APN)
	if pol == nil {
		return nil, true
	}
	sess.UsagePolicy, sess.ProfileULBps, sess.ProfileDLBps = pol.ID, prof.AMBRUL, prof.AMBRDL
	st, err := Usage(ctx, p.c.Store, sub, pol)
	if err != nil {
		return nil, true // fail open: counting must not block service
	}
	if st.Exhausted {
		if pol.Block {
			return nil, false
		}
		sess.Throttled = true
		return []*d.AVP{ambr(pol.ThrottleUL, pol.ThrottleDL)}, true
	}
	return []*d.AVP{d.EventTrigger.U32(eventUsageReport), usageInfo(pol, grant(pol, st.Remaining))}, true
}

// usageUpdate counts a usage report (CCR-U or CCR-T) and returns the AVPs
// for the answer: the next threshold, or the throttled rate.
func (p *PCRF) usageUpdate(ctx context.Context, req *d.Message, sess *model.PolicySession, final bool) []*d.AVP {
	if sess.UsagePolicy == "" {
		return nil
	}
	sub, err := p.c.Store.Subscriber(ctx, sess.IMSI)
	if err != nil {
		return nil
	}
	pol := policyFor(ctx, p.c.Store, sub, sess.APN)
	if pol == nil || pol.ID != sess.UsagePolicy {
		return nil
	}
	used := reportedUsage(req, pol)
	p.addUsage(ctx, sub, pol, used)
	if final || used == 0 && !req.Has(d.UsageMonitoringInformation) {
		return nil
	}
	st, err := Usage(ctx, p.c.Store, sub, pol)
	if err != nil {
		return nil
	}
	if !st.Exhausted {
		if sess.Throttled {
			return nil
		}
		return []*d.AVP{usageInfo(pol, grant(pol, st.Remaining))}
	}
	if sess.Throttled {
		return nil
	}
	sess.Throttled = true
	p.c.Emit(ctx, model.Event{Type: "usage.exhausted", IMSI: sub.IMSI, MemberID: sub.MemberID, Interface: "Gx", Node: sess.PGWHost,
		Data: map[string]any{"policy": pol.ID, "used": st.Used, "quota": st.Quota, "apn": sess.APN, "blocked": pol.Block}})
	if pol.Block {
		go func(s model.PolicySession) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := p.sendGx(ctx, &s, d.SessionReleaseCause.U32(releaseUESubscription)); err != nil {
				p.c.Log.Warn("session release after allowance failed", "session", s.ID, "err", err)
			}
		}(*sess)
		return nil
	}
	return []*d.AVP{ambr(pol.ThrottleUL, pol.ThrottleDL)}
}

// RestoreSessions lifts throttling on this site's sessions whose allowance
// is available again (new period or a manual reset) and restarts
// monitoring. imsi limits the sweep to one subscriber when set.
func (p *PCRF) RestoreSessions(ctx context.Context, imsi string) int {
	f := store.Filter{Limit: 5000}
	if imsi != "" {
		f.Search = imsi
	}
	sessions, _, err := store.List[model.PolicySession](ctx, p.c.Store, f)
	if err != nil {
		return 0
	}
	restored := 0
	for _, sess := range sessions {
		if !sess.Throttled || imsi != "" && sess.IMSI != imsi {
			continue
		}
		sub, err := p.c.Store.Subscriber(ctx, sess.IMSI)
		if err != nil {
			continue
		}
		pol := policyFor(ctx, p.c.Store, sub, sess.APN)
		if pol != nil {
			if st, err := Usage(ctx, p.c.Store, sub, pol); err != nil || st.Exhausted {
				continue
			}
		}
		avps := []*d.AVP{ambr(sess.ProfileULBps, sess.ProfileDLBps)}
		if pol != nil {
			st, _ := Usage(ctx, p.c.Store, sub, pol)
			avps = append(avps, d.EventTrigger.U32(eventUsageReport), usageInfo(pol, grant(pol, st.Remaining)))
		}
		if err := p.sendGx(ctx, sess, avps...); err != nil {
			p.c.Log.Warn("restoring throttled session failed", "session", sess.ID, "err", err)
			continue
		}
		sess.Throttled = false
		_ = p.c.Store.Put(ctx, sess)
		restored++
		p.c.Emit(ctx, model.Event{Type: "usage.reset", IMSI: sess.IMSI, MemberID: sess.MemberID, Interface: "Gx", Node: sess.PGWHost,
			Data: map[string]any{"apn": sess.APN}})
	}
	return restored
}

// sweep restores throttled sessions when a new period starts.
func (p *PCRF) sweep(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			p.RestoreSessions(ctx, "")
		}
	}
}
