package model

import (
	"regexp"
	"strings"
	"time"
)

// ApplyDefaults fills the defaults every new or edited subscription gets:
// active status, MILENAGE with AMF 8000, packet-only access, a default
// UE-AMBR and APN, and IMS identities derived from the IMSI and MSISDN.
func ApplyDefaults(sub *Subscriber, mem *Member) {
	if sub.Status == "" {
		sub.Status = "active"
	}
	if sub.Auth.Algorithm == "" {
		sub.Auth.Algorithm = "milenage"
	}
	if sub.Auth.AMF == "" {
		sub.Auth.AMF = "8000"
	}
	sub.Auth.AMF = strings.ToLower(sub.Auth.AMF)
	sub.MSISDN = strings.TrimPrefix(sub.MSISDN, "+")
	if sub.EPS.NetworkAccessMode == "" {
		sub.EPS.NetworkAccessMode = "packet_only"
	}
	if sub.EPS.AMBRUL == 0 && sub.EPS.AMBRDL == 0 {
		sub.EPS.AMBRUL, sub.EPS.AMBRDL = 50_000_000, 150_000_000
	}
	if sub.EPS.Enabled && sub.EPS.DefaultAPN == "" && len(sub.EPS.APNs) > 0 {
		sub.EPS.DefaultAPN = sub.EPS.APNs[0]
	}
	if sub.IMS.Enabled {
		domain := mem.IMSDomain
		if sub.IMS.IMPI == "" {
			sub.IMS.IMPI = sub.IMSI + "@" + domain
		}
		if len(sub.IMS.IMPUs) == 0 {
			sub.IMS.IMPUs = append(sub.IMS.IMPUs, IMPU{URI: "sip:" + sub.IMSI + "@" + domain, ImplicitSet: 1, Barred: true})
			if sub.MSISDN != "" {
				sub.IMS.IMPUs = append(sub.IMS.IMPUs,
					IMPU{URI: "sip:+" + sub.MSISDN + "@" + domain, ImplicitSet: 1},
					IMPU{URI: "tel:+" + sub.MSISDN, ImplicitSet: 1})
			}
		}
	}
}

// AutoProvision creates a subscription the first time a SIM from the
// member's inventory authenticates, so cards work as soon as they are
// inserted. It is the keyed equivalent of osmo-hlr's create-on-demand.
type AutoProvision struct {
	Enabled         bool     `json:"enabled"`
	APNs            []string `json:"apns,omitempty"` // APN profile ids
	DefaultAPN      string   `json:"default_apn,omitempty"`
	CircuitSwitched bool     `json:"circuit_switched,omitempty"`
	SMS             bool     `json:"sms,omitempty"`
	IMS             bool     `json:"ims,omitempty"`
	IMSProfile      string   `json:"ims_profile,omitempty"`
	FiveG           bool     `json:"5g,omitempty"`
	AllocateMSISDN  bool     `json:"allocate_msisdn,omitempty"`
	UsagePolicy     string   `json:"usage_policy,omitempty"`
	Test            bool     `json:"test,omitempty"`
	Label           string   `json:"label,omitempty"`
}

// USSD route actions.
const (
	USSDInternal = "internal"
	USSDEUSE     = "euse"
	USSDHTTP     = "http"
)

// USSDRoute sends USSD codes starting with Prefix to a built-in handler,
// an external USSD entity (EUSE) connected over GSUP, or an HTTP
// application. Routes with a member apply to that member's subscribers and
// win over federation-wide routes; the longest prefix wins within each.
type USSDRoute struct {
	ID          string `json:"id"`
	MemberID    string `json:"member_id,omitempty"`
	Prefix      string `json:"prefix"`
	Action      string `json:"action"`
	Handler     string `json:"handler,omitempty"` // own-msisdn | own-imsi | own-info | echo
	EUSE        string `json:"euse,omitempty"`    // IPA name of the EUSE
	URL         string `json:"url,omitempty"`
	Secret      string `json:"secret,omitempty"` // signs HTTP requests (HMAC-SHA256)
	SecretSet   bool   `json:"secret_set,omitempty"`
	TimeoutMS   int    `json:"timeout_ms,omitempty"`
	Description string `json:"description,omitempty"`
	Enabled     bool   `json:"enabled"`
	Meta
}

func (r *USSDRoute) DocKind() string   { return KindUSSDRoute }
func (r *USSDRoute) DocID() string     { return r.ID }
func (r *USSDRoute) DocMember() string { return r.MemberID }
func (r *USSDRoute) DocMeta() *Meta    { return &r.Meta }
func (r *USSDRoute) DocKeys() []Key    { return nil }
func (r *USSDRoute) DocStatus() string { return r.Action }
func (r *USSDRoute) DocSearch() string {
	return strings.ToLower(r.ID + " " + r.Prefix + " " + r.Description + " " + r.EUSE + " " + r.URL)
}

// Webhook delivers subscriber events to an HTTP endpoint, signed with
// HMAC-SHA256. A member webhook only receives that member's events.
type Webhook struct {
	ID        string   `json:"id"`
	MemberID  string   `json:"member_id,omitempty"`
	Name      string   `json:"name"`
	URL       string   `json:"url"`
	Secret    string   `json:"secret,omitempty"`
	SecretSet bool     `json:"secret_set,omitempty"`
	Events    []string `json:"events"` // event types, or "*"
	Enabled   bool     `json:"enabled"`
	Meta
}

func (h *Webhook) DocKind() string   { return KindWebhook }
func (h *Webhook) DocID() string     { return h.ID }
func (h *Webhook) DocMember() string { return h.MemberID }
func (h *Webhook) DocMeta() *Meta    { return &h.Meta }
func (h *Webhook) DocKeys() []Key    { return nil }
func (h *Webhook) DocStatus() string {
	if h.Enabled {
		return "enabled"
	}
	return "disabled"
}
func (h *Webhook) DocSearch() string { return strings.ToLower(h.ID + " " + h.Name + " " + h.URL) }

// Wants reports whether the webhook subscribes to an event type.
func (h *Webhook) Wants(typ string) bool {
	for _, e := range h.Events {
		if e == "*" || e == typ || strings.HasSuffix(e, ".*") && strings.HasPrefix(typ, strings.TrimSuffix(e, "*")) {
			return true
		}
	}
	return false
}

// Event is one entry of a subscriber's activity log: an authentication,
// registration, location change, device change, policy session or
// provisioning action, as seen by this site.
type Event struct {
	Seq       int64          `json:"seq"`
	Time      time.Time      `json:"time"`
	Type      string         `json:"type"`
	IMSI      string         `json:"imsi,omitempty"`
	MemberID  string         `json:"member_id,omitempty"`
	Interface string         `json:"interface,omitempty"`
	Node      string         `json:"node,omitempty"`
	Result    string         `json:"result,omitempty"`
	Site      string         `json:"site,omitempty"`
	Data      map[string]any `json:"data,omitempty"`
}

// Usage periods.
const (
	PeriodDaily   = "daily"
	PeriodWeekly  = "weekly"
	PeriodMonthly = "monthly"
)

// UsagePolicy is a fair usage allowance enforced by the PCRF through Gx
// usage monitoring (TS 29.212 §4.5.17): once a subscriber has used
// QuotaBytes in the period, the APN-AMBR drops to the throttle rate (or
// the session is refused) until the next period starts.
type UsagePolicy struct {
	ID         string   `json:"id"`
	MemberID   string   `json:"member_id"`
	Name       string   `json:"name"`
	APNs       []string `json:"apns,omitempty"` // APN names counted (empty: every APN)
	Period     string   `json:"period"`
	ResetDay   int      `json:"reset_day,omitempty"` // monthly: 1 to 28
	QuotaBytes uint64   `json:"quota_bytes"`
	ThrottleUL uint64   `json:"throttle_ul"`
	ThrottleDL uint64   `json:"throttle_dl"`
	Block      bool     `json:"block,omitempty"` // refuse new sessions instead of throttling
	Enabled    bool     `json:"enabled"`
	Meta
}

func (u *UsagePolicy) DocKind() string   { return KindUsagePolicy }
func (u *UsagePolicy) DocID() string     { return u.ID }
func (u *UsagePolicy) DocMember() string { return u.MemberID }
func (u *UsagePolicy) DocMeta() *Meta    { return &u.Meta }
func (u *UsagePolicy) DocKeys() []Key    { return nil }
func (u *UsagePolicy) DocStatus() string { return u.Period }
func (u *UsagePolicy) DocSearch() string { return strings.ToLower(u.ID + " " + u.Name) }

// Counts reports whether traffic on apn counts towards the allowance.
func (u *UsagePolicy) Counts(apn string) bool {
	if len(u.APNs) == 0 {
		return true
	}
	for _, a := range u.APNs {
		if strings.EqualFold(a, apn) {
			return true
		}
	}
	return false
}

// PeriodStart returns the start of the period containing t (UTC).
func (u *UsagePolicy) PeriodStart(t time.Time) time.Time {
	t = t.UTC()
	day := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
	switch u.Period {
	case PeriodDaily:
		return day
	case PeriodWeekly:
		wd := (int(day.Weekday()) + 6) % 7 // weeks start on Monday
		return day.AddDate(0, 0, -wd)
	default:
		rd := u.ResetDay
		if rd < 1 || rd > 28 {
			rd = 1
		}
		start := time.Date(t.Year(), t.Month(), rd, 0, 0, 0, 0, time.UTC)
		if t.Before(start) {
			start = start.AddDate(0, -1, 0)
		}
		return start
	}
}

// NextPeriod returns the start of the period after the one containing t.
func (u *UsagePolicy) NextPeriod(t time.Time) time.Time {
	s := u.PeriodStart(t)
	switch u.Period {
	case PeriodDaily:
		return s.AddDate(0, 0, 1)
	case PeriodWeekly:
		return s.AddDate(0, 0, 7)
	default:
		return s.AddDate(0, 1, 0)
	}
}

// Usage is one site's byte count for a subscriber in the current period.
// Each site writes only its own document (id imsi|site), so replicated
// counters add up without conflicts.
type Usage struct {
	ID          string    `json:"id"`
	IMSI        string    `json:"imsi"`
	MemberID    string    `json:"member_id"`
	Site        string    `json:"site"`
	Policy      string    `json:"policy"`
	PeriodStart time.Time `json:"period_start"`
	Bytes       uint64    `json:"bytes"`
	Meta
}

func (u *Usage) DocKind() string   { return KindUsage }
func (u *Usage) DocID() string     { return u.ID }
func (u *Usage) DocMember() string { return u.MemberID }
func (u *Usage) DocMeta() *Meta    { return &u.Meta }
func (u *Usage) DocKeys() []Key    { return nil }
func (u *Usage) DocStatus() string { return "" }
func (u *Usage) DocSearch() string { return u.IMSI }

// WildcardRegexp compiles a wildcarded public identity. The TS 23.003
// §13.5 form keeps a regular expression between exclamation marks inside
// the URI ("sip:conf-!.*!@ims.example"); any other value is a regular
// expression over the whole identity.
func WildcardRegexp(pattern string) (*regexp.Regexp, error) {
	if strings.Count(pattern, "!") >= 2 {
		var sb strings.Builder
		sb.WriteString("^")
		parts := strings.Split(pattern, "!")
		for i, p := range parts {
			if i%2 == 1 {
				sb.WriteString("(?:" + p + ")")
			} else {
				sb.WriteString(regexp.QuoteMeta(p))
			}
		}
		sb.WriteString("$")
		return regexp.Compile("(?i)" + sb.String())
	}
	return regexp.Compile("(?i)^(?:" + pattern + ")$")
}

// IMPUFor returns the subscriber's identity matching uri, distinct or
// wildcarded, and whether it matched through a wildcard. A distinct
// identity matches spelt as uri is, or else as the same number spelt with
// or without the '+'.
func (s *Subscriber) IMPUFor(uri string) (*IMPU, bool) {
	n := NormalizeIMPU(uri)
	for i := range s.IMS.IMPUs {
		u := &s.IMS.IMPUs[i]
		if u.Wildcard == "" && NormalizeIMPU(u.URI) == n {
			return u, false
		}
	}
	for i := range s.IMS.IMPUs {
		u := &s.IMS.IMPUs[i]
		if u.Wildcard == "" && SameIMPU(u.URI, uri) {
			return u, false
		}
	}
	for i := range s.IMS.IMPUs {
		u := &s.IMS.IMPUs[i]
		if u.Wildcard == "" {
			continue
		}
		if u.Wildcard == uri {
			return u, true
		}
		if re, err := WildcardRegexp(u.Wildcard); err == nil && re.MatchString(uri) {
			return u, true
		}
	}
	return nil, false
}
