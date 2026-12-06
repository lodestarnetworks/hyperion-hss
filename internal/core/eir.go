package core

import (
	"context"
	"regexp"
	"sort"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/model"
	"lodestarnetworks.co.uk/hyperion/internal/store"
)

// eirRule is a compiled regular-expression EIR entry.
type eirRule struct {
	member string
	imei   *regexp.Regexp
	imsi   *regexp.Regexp // nil matches every IMSI
	status string
}

type eirCache struct {
	mu     sync.Mutex
	rules  []eirRule
	loaded time.Time
}

// InvalidateEIR drops the compiled regular-expression rules after an
// equipment list change.
func (c *Core) InvalidateEIR() {
	c.eir.mu.Lock()
	c.eir.loaded = time.Time{}
	c.eir.mu.Unlock()
}

func (c *Core) eirRules(ctx context.Context) []eirRule {
	c.eir.mu.Lock()
	defer c.eir.mu.Unlock()
	if time.Since(c.eir.loaded) < 30*time.Second {
		return c.eir.rules
	}
	all, _, err := store.List[model.Equipment](ctx, c.Store, store.Filter{})
	if err != nil {
		return c.eir.rules
	}
	var rules []eirRule
	for _, e := range all {
		if !e.Regex {
			continue
		}
		re, err := regexp.Compile("^(?:" + e.IMEI + ")$")
		if err != nil {
			continue
		}
		r := eirRule{member: e.MemberID, imei: re, status: e.Status}
		if e.IMSI != "" {
			if r.imsi, err = regexp.Compile("^(?:" + e.IMSI + ")$"); err != nil {
				continue
			}
		}
		rules = append(rules, r)
	}
	// Member lists before federation-wide lists, IMSI-bound rules first.
	sort.SliceStable(rules, func(i, j int) bool {
		if (rules[i].member != "") != (rules[j].member != "") {
			return rules[i].member != ""
		}
		return rules[i].imsi != nil && rules[j].imsi == nil
	})
	c.eir.rules, c.eir.loaded = rules, time.Now()
	return rules
}

// EquipmentStatus resolves an IMEI (14 to 16 digits) presented by a
// subscriber against the member and federation-wide equipment lists. Exact
// entries win over TAC entries, IMSI-bound entries over unbound ones, and
// regular-expression rules apply last; anything unmatched gets the
// configured unknown status.
func (c *Core) EquipmentStatus(ctx context.Context, member, imei, imsi string) string {
	imei14 := imei
	if len(imei14) > 14 {
		imei14 = imei14[:14]
	}
	tac := imei14
	if len(tac) > 8 {
		tac = tac[:8]
	}
	var ids []string
	for _, key := range []string{imei14, tac} {
		if imsi != "" {
			ids = append(ids, member+"/"+key+"@"+imsi, "/"+key+"@"+imsi)
		}
		ids = append(ids, member+"/"+key, "/"+key)
	}
	for _, id := range ids {
		if e, err := store.Get[model.Equipment](ctx, c.Store, id); err == nil {
			return e.Status
		}
	}
	for _, r := range c.eirRules(ctx) {
		if r.member != "" && r.member != member {
			continue
		}
		if !r.imei.MatchString(imei) && !r.imei.MatchString(imei14) {
			continue
		}
		if r.imsi != nil && !r.imsi.MatchString(imsi) {
			continue
		}
		return r.status
	}
	return c.Cfg.EIR.UnknownStatus
}
