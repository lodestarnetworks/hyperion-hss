// Package federation implements the Community Networks Federation policy
// engine: strict member separation (each subscriber, PLMN, number and IMS
// identity belongs to exactly one member), per-member service permissions,
// and explicit federation roaming agreements with a validation lifecycle.
package federation

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/model"
	"lodestarnetworks.co.uk/hyperion/internal/store"
)

// Config tunes policy enforcement.
type Config struct {
	AllowExternalRoaming bool `yaml:"allow_external_roaming" json:"allow_external_roaming"`
	EnforceNumberRanges  bool `yaml:"enforce_number_ranges" json:"enforce_number_ranges"`
	EnforceIMSIPrefix    bool `yaml:"enforce_imsi_prefix" json:"enforce_imsi_prefix"`
}

// Service is a service class subject to permission and roaming checks.
type Service string

const (
	ServiceData   Service = "data"
	ServiceVoice  Service = "voice"
	ServiceSMS    Service = "sms"
	ServiceNonEPC Service = "non_3gpp"
	ServiceLegacy Service = "legacy"
)

// Policy evaluates federation rules against the store.
type Policy struct {
	st  *store.Store
	cfg Config

	mu         sync.RWMutex
	members    map[string]*model.Member
	byPLMN     map[string]*model.Member
	byRealm    map[string]*model.Member
	agreements []*model.RoamingAgreement
	loaded     time.Time
}

// New creates a policy engine.
func New(st *store.Store, cfg Config) *Policy {
	return &Policy{st: st, cfg: cfg}
}

// Config returns the policy configuration.
func (p *Policy) Config() Config { return p.cfg }

// Invalidate forces the member/agreement cache to reload.
func (p *Policy) Invalidate() {
	p.mu.Lock()
	p.loaded = time.Time{}
	p.mu.Unlock()
}

func (p *Policy) refresh(ctx context.Context) error {
	p.mu.RLock()
	fresh := time.Since(p.loaded) < 5*time.Second
	p.mu.RUnlock()
	if fresh {
		return nil
	}
	members, _, err := store.List[model.Member](ctx, p.st, store.Filter{})
	if err != nil {
		return err
	}
	agreements, _, err := store.List[model.RoamingAgreement](ctx, p.st, store.Filter{})
	if err != nil {
		return err
	}
	m := map[string]*model.Member{}
	bp := map[string]*model.Member{}
	br := map[string]*model.Member{}
	for _, mem := range members {
		m[mem.ID] = mem
		for _, pl := range mem.PLMNs {
			bp[pl.String()] = mem
		}
		for _, r := range append([]string{mem.Realm, mem.IMSDomain}, mem.ExtraRealms...) {
			if r != "" {
				br[strings.ToLower(r)] = mem
			}
		}
	}
	p.mu.Lock()
	p.members, p.byPLMN, p.byRealm, p.agreements, p.loaded = m, bp, br, agreements, time.Now()
	p.mu.Unlock()
	return nil
}

// Member returns a cached member.
func (p *Policy) Member(ctx context.Context, id string) (*model.Member, error) {
	if err := p.refresh(ctx); err != nil {
		return nil, err
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	if m := p.members[id]; m != nil {
		return m, nil
	}
	return nil, store.ErrNotFound
}

// Members returns all cached members.
func (p *Policy) Members(ctx context.Context) []*model.Member {
	_ = p.refresh(ctx)
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]*model.Member, 0, len(p.members))
	for _, m := range p.members {
		out = append(out, m)
	}
	slices.SortFunc(out, func(a, b *model.Member) int { return strings.Compare(a.ID, b.ID) })
	return out
}

// MemberByPLMN returns the member owning a PLMN, or nil.
func (p *Policy) MemberByPLMN(ctx context.Context, plmn string) *model.Member {
	_ = p.refresh(ctx)
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.byPLMN[plmn]
}

// MemberForIMSI returns the member whose PLMN prefixes the IMSI.
func (p *Policy) MemberForIMSI(ctx context.Context, imsi string) *model.Member {
	_ = p.refresh(ctx)
	p.mu.RLock()
	defer p.mu.RUnlock()
	if len(imsi) >= 6 {
		if m := p.byPLMN[imsi[:6]]; m != nil {
			return m
		}
	}
	if len(imsi) >= 5 {
		return p.byPLMN[imsi[:5]]
	}
	return nil
}

// MemberByRealm returns the member owning an EPC realm or IMS domain.
func (p *Policy) MemberByRealm(ctx context.Context, realm string) *model.Member {
	_ = p.refresh(ctx)
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.byRealm[strings.ToLower(realm)]
}

// ServesRealm reports whether any member owns the realm.
func (p *Policy) ServesRealm(realm string) bool {
	return p.MemberByRealm(context.Background(), realm) != nil
}

// Decision is the outcome of an access check.
type Decision struct {
	Allowed       bool                    `json:"allowed"`
	Reason        string                  `json:"reason"`
	Roaming       bool                    `json:"roaming"`
	Home          string                  `json:"home_member"`
	Visited       string                  `json:"visited_member,omitempty"`
	VisitedPLMN   string                  `json:"visited_plmn,omitempty"`
	Agreement     *model.RoamingAgreement `json:"agreement,omitempty"`
	LocalBreakout bool                    `json:"local_breakout"`
}

func deny(d Decision, format string, a ...any) Decision {
	d.Allowed = false
	d.Reason = fmt.Sprintf(format, a...)
	return d
}

func serviceAllowed(s model.Services, svc Service) bool {
	switch svc {
	case ServiceData:
		return s.EPS
	case ServiceVoice:
		return s.IMS
	case ServiceSMS:
		return s.SMS
	case ServiceNonEPC:
		return s.NonEPC
	case ServiceLegacy:
		return s.Legacy
	}
	return false
}

func agreementCovers(a *model.RoamingAgreement, svc Service) bool {
	switch svc {
	case ServiceData, ServiceNonEPC, ServiceLegacy:
		return a.Services.Data
	case ServiceVoice:
		return a.Services.Voice
	case ServiceSMS:
		return a.Services.SMS
	}
	return false
}

// CheckAccess evaluates whether sub (owned by home) may use svc while served
// by visitedPLMN (MCC+MNC digits; empty means the home network).
func (p *Policy) CheckAccess(ctx context.Context, sub *model.Subscriber, home *model.Member, visitedPLMN string, svc Service) Decision {
	d := Decision{Home: home.ID, VisitedPLMN: visitedPLMN}
	if home.Status == "suspended" {
		return deny(d, "home member %s is suspended", home.ID)
	}
	if !serviceAllowed(home.Services, svc) {
		return deny(d, "member %s is not permitted the %s service", home.ID, svc)
	}
	if !sub.Active() {
		return deny(d, "subscriber status is %s", sub.Status)
	}
	if visitedPLMN == "" || home.OwnsPLMN(visitedPLMN) {
		d.Allowed, d.Reason = true, "home network"
		return d
	}
	d.Roaming = true
	if err := p.refresh(ctx); err != nil {
		return deny(d, "policy unavailable: %v", err)
	}
	if !home.Services.Roaming {
		return deny(d, "member %s has not enabled federation roaming", home.ID)
	}
	if !sub.Roaming.Allowed {
		return deny(d, "subscriber roaming is barred")
	}
	rule := home.RoamingRuleFor(visitedPLMN)
	if rule != nil && !rule.Allow {
		return deny(d, "roaming rule %s bars %s", ruleName(rule), visitedPLMN)
	}
	p.mu.RLock()
	visited := p.byPLMN[visitedPLMN]
	agreements := p.agreements
	p.mu.RUnlock()
	now := time.Now()
	usable := func(a *model.RoamingAgreement) bool {
		if a.HomeMember != home.ID || !agreementCovers(a, svc) {
			return false
		}
		if a.ValidFrom != nil && now.Before(*a.ValidFrom) || a.ValidUntil != nil && now.After(*a.ValidUntil) {
			return false
		}
		return a.Status == "active" || a.Status == "testing" && sub.Test
	}
	if visited == nil {
		if rule != nil {
			d.Allowed, d.Reason = true, "roaming rule "+ruleName(rule)
			return d
		}
		if !p.cfg.AllowExternalRoaming {
			return deny(d, "visited PLMN %s is not a federation member", visitedPLMN)
		}
		for _, a := range agreements {
			if a.VisitedMember == "" && usable(a) && slices.ContainsFunc(a.VisitedPLMNs, func(x model.PLMN) bool { return x.String() == visitedPLMN }) {
				d.Allowed, d.Agreement, d.LocalBreakout = true, a, a.LocalBreakout
				d.Reason = "external roaming agreement " + a.ID
				return d
			}
		}
		return deny(d, "no external roaming agreement covers %s", visitedPLMN)
	}
	d.Visited = visited.ID
	if !visited.Active() {
		return deny(d, "visited member %s is %s", visited.ID, visited.Status)
	}
	if len(sub.Roaming.AllowedMembers) > 0 && !slices.Contains(sub.Roaming.AllowedMembers, visited.ID) {
		return deny(d, "subscriber is not permitted on %s", visited.ID)
	}
	var testingOnly bool
	for _, a := range agreements {
		if a.VisitedMember != visited.ID {
			continue
		}
		if usable(a) {
			d.Allowed, d.Agreement, d.LocalBreakout = true, a, a.LocalBreakout
			d.Reason = fmt.Sprintf("federation agreement %s (%s)", a.ID, a.Status)
			return d
		}
		if a.HomeMember == home.ID && a.Status == "testing" {
			testingOnly = true
		}
	}
	if testingOnly {
		return deny(d, "agreement from %s to %s is in validation, only test subscribers may roam", home.ID, visited.ID)
	}
	return deny(d, "no active %s roaming agreement from %s to %s", svc, home.ID, visited.ID)
}

var (
	reDigits = regexp.MustCompile(`^[0-9]+$`)
	reAPN    = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9.-]{0,98}[a-zA-Z0-9])?$`)
	reHex    = regexp.MustCompile(`^[0-9a-fA-F]+$`)
)

func ruleName(r *model.RoamingRule) string {
	if r.Name != "" {
		return r.Name
	}
	return r.MCC + "-" + r.MNC
}

// ValidationError lists provisioning rule violations.
type ValidationError struct{ Problems []string }

func (e *ValidationError) Error() string { return strings.Join(e.Problems, "; ") }

// ValidateSubscriber checks member separation and data integrity rules.
func (p *Policy) ValidateSubscriber(ctx context.Context, sub *model.Subscriber, mem *model.Member) error {
	var probs []string
	add := func(f string, a ...any) { probs = append(probs, fmt.Sprintf(f, a...)) }
	if !reDigits.MatchString(sub.IMSI) || len(sub.IMSI) < 6 || len(sub.IMSI) > 15 {
		add("IMSI must be 6 to 15 digits")
	} else if p.cfg.EnforceIMSIPrefix && !mem.OwnsIMSI(sub.IMSI) {
		add("IMSI %s does not belong to a PLMN of member %s", sub.IMSI, mem.ID)
	}
	for _, n := range append([]string{sub.MSISDN}, sub.AMSISDNs...) {
		if n == "" {
			continue
		}
		if !reDigits.MatchString(n) || len(n) < 5 || len(n) > 15 {
			add("MSISDN %q must be 5 to 15 digits in international format without +", n)
		} else if p.cfg.EnforceNumberRanges && len(mem.NumberRanges) > 0 && mem.NumberRangeFor(n) == nil {
			add("MSISDN %s is outside the number ranges assigned to member %s", n, mem.ID)
		}
	}
	switch sub.Status {
	case "", "active", "barred", "suspended":
	default:
		add("unknown status %q", sub.Status)
	}
	switch sub.Auth.Algorithm {
	case "milenage", "tuak", "xor":
	default:
		add("auth.algorithm must be milenage, tuak or xor")
	}
	if len(sub.Auth.AMF) != 4 || !reHex.MatchString(sub.Auth.AMF) {
		add("auth.amf must be 4 hex digits")
	}
	if sub.EPS.Enabled {
		seen := map[uint32]string{}
		for _, id := range sub.EPS.APNs {
			apn, err := store.Get[model.APNProfile](ctx, p.st, id)
			if err != nil {
				add("APN profile %q not found", id)
				continue
			}
			if apn.MemberID != mem.ID && apn.MemberID != "" {
				add("APN profile %q belongs to member %s", id, apn.MemberID)
			}
			if prev, dup := seen[apn.ContextID]; dup {
				add("APN profiles %s and %s share context id %d", prev, id, apn.ContextID)
			}
			seen[apn.ContextID] = id
		}
		if sub.EPS.DefaultAPN != "" && !slices.Contains(sub.EPS.APNs, sub.EPS.DefaultAPN) {
			add("default APN %q is not in the subscriber's APN list", sub.EPS.DefaultAPN)
		}
		if len(sub.EPS.APNs) == 0 {
			add("an EPS subscription needs at least one APN profile")
		}
	}
	if sub.IMS.Enabled {
		if sub.IMS.IMPI == "" {
			add("IMS requires an IMPI")
		}
		if len(sub.IMS.IMPUs) == 0 {
			add("IMS requires at least one IMPU")
		}
		for _, u := range sub.IMS.IMPUs {
			l := strings.ToLower(u.URI)
			if !strings.HasPrefix(l, "sip:") && !strings.HasPrefix(l, "tel:") && !strings.HasPrefix(l, "sips:") {
				add("IMPU %q must be a sip:, sips: or tel: URI", u.URI)
			}
			if strings.HasPrefix(l, "tel:") && p.cfg.EnforceNumberRanges && len(mem.NumberRanges) > 0 {
				num := strings.TrimPrefix(strings.SplitN(u.URI[4:], ";", 2)[0], "+")
				if mem.NumberRangeFor(num) == nil {
					add("tel URI %s is outside member %s number ranges", u.URI, mem.ID)
				}
			}
			if u.ASName != "" && !strings.HasPrefix(strings.ToLower(u.ASName), "sip:") {
				add("as_name of %s must be a SIP URI", u.URI)
			}
			if u.Wildcard != "" {
				if _, err := model.WildcardRegexp(u.Wildcard); err != nil {
					add("wildcard IMPU pattern %q is invalid", u.Wildcard)
				}
			}
		}
		if id := sub.IMS.ServiceProfileID; id != "" {
			sp, err := store.Get[model.IMSServiceProfile](ctx, p.st, id)
			if err != nil {
				add("IMS service profile %q not found", id)
			} else if sp.MemberID != mem.ID && sp.MemberID != "" {
				add("IMS service profile %q belongs to member %s", id, sp.MemberID)
			}
		}
	}
	if len(probs) > 0 {
		return &ValidationError{Problems: probs}
	}
	return nil
}

// ValidateMember checks member configuration.
func ValidateMember(m *model.Member) error {
	var probs []string
	if m.ID == "" || !regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,40}$`).MatchString(m.ID) {
		probs = append(probs, "id must be 2-41 lowercase letters, digits or hyphens")
	}
	if m.Name == "" {
		probs = append(probs, "name is required")
	}
	if len(m.PLMNs) == 0 {
		probs = append(probs, "at least one PLMN is required")
	}
	for _, pl := range m.PLMNs {
		if err := pl.Validate(); err != nil {
			probs = append(probs, err.Error())
		}
	}
	for _, r := range m.NumberRanges {
		if !reDigits.MatchString(r.Start) || !reDigits.MatchString(r.End) || len(r.Start) != len(r.End) || r.Start > r.End {
			probs = append(probs, fmt.Sprintf("number range %s-%s must be equal-length digit strings with start <= end", r.Start, r.End))
		}
	}
	switch m.Status {
	case "", "active", "onboarding", "suspended":
	default:
		probs = append(probs, "status must be active, onboarding or suspended")
	}
	digits := func(v string, n ...int) bool {
		return strings.Trim(v, "0123456789") == "" && slices.Contains(n, len(v))
	}
	for i, r := range m.RoamingRules {
		if !digits(r.MCC, 3) || r.MNC != "*" && !digits(r.MNC, 2, 3) {
			probs = append(probs, fmt.Sprintf("roaming rule %d needs a 3-digit MCC and a 2 or 3-digit MNC (or * for every network)", i+1))
		}
	}
	if len(probs) > 0 {
		return &ValidationError{Problems: probs}
	}
	return nil
}

// ValidateAPN checks an APN profile.
func ValidateAPN(a *model.APNProfile) error {
	var probs []string
	if !reAPN.MatchString(a.APN) && a.APN != "*" {
		probs = append(probs, "apn must be a valid APN network identifier")
	}
	if a.ContextID == 0 {
		probs = append(probs, "context_id must be >= 1")
	}
	switch a.PDNType {
	case "ipv4", "ipv6", "ipv4v6", "ipv4_or_ipv6", "non_ip", "ethernet":
	default:
		probs = append(probs, "pdn_type must be ipv4, ipv6, ipv4v6, ipv4_or_ipv6, non_ip or ethernet")
	}
	if a.QCI < 1 || a.QCI > 255 {
		probs = append(probs, "qci must be 1-255")
	}
	if a.ARPPriority < 1 || a.ARPPriority > 15 {
		probs = append(probs, "arp_priority must be 1-15")
	}
	if a.QoSSubscribed != "" && !reHex.MatchString(a.QoSSubscribed) {
		probs = append(probs, "qos_subscribed must be hex")
	}
	if len(probs) > 0 {
		return &ValidationError{Problems: probs}
	}
	return nil
}

// ErrScope is returned when a principal acts outside its member scope.
var ErrScope = errors.New("outside your member scope")
