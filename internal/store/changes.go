package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/model"
)

// Change is one replicated mutation.
type Change struct {
	Seq     int64           `json:"seq"`
	Kind    string          `json:"kind"`
	ID      string          `json:"id"`
	Version int64           `json:"version"`
	Site    string          `json:"site"`
	Deleted bool            `json:"deleted,omitempty"`
	Body    json.RawMessage `json:"body"`
}

var kinds = map[string]func() model.Doc{
	model.KindMember:         func() model.Doc { return &model.Member{} },
	model.KindSubscriber:     func() model.Doc { return &model.Subscriber{} },
	model.KindSecret:         func() model.Doc { return &model.SecretDoc{} },
	model.KindEPSState:       func() model.Doc { return &model.EPSState{} },
	model.KindIMSState:       func() model.Doc { return &model.IMSState{} },
	model.KindAPN:            func() model.Doc { return &model.APNProfile{} },
	model.KindIMSProfile:     func() model.Doc { return &model.IMSServiceProfile{} },
	model.KindRoaming:        func() model.Doc { return &model.RoamingAgreement{} },
	model.KindEquipment:      func() model.Doc { return &model.Equipment{} },
	model.KindShRepository:   func() model.Doc { return &model.ShRepository{} },
	model.KindShSubscription: func() model.Doc { return &model.ShSubscription{} },
	model.KindUser:           func() model.Doc { return &model.User{} },
	model.KindAPIKey:         func() model.Doc { return &model.APIKey{} },
	model.KindSIM:            func() model.Doc { return &model.SIMCard{} },
	model.KindChargingRule:   func() model.Doc { return &model.ChargingRule{} },
	model.KindPolicySession:  func() model.Doc { return &model.PolicySession{} },
	model.KindRxSession:      func() model.Doc { return &model.RxSession{} },
	model.KindUSSDRoute:      func() model.Doc { return &model.USSDRoute{} },
	model.KindWebhook:        func() model.Doc { return &model.Webhook{} },
	model.KindUsagePolicy:    func() model.Doc { return &model.UsagePolicy{} },
	model.KindUsage:          func() model.Doc { return &model.Usage{} },
}

// NewDoc returns an empty document of the given kind, or nil.
func NewDoc(kind string) model.Doc {
	if f := kinds[kind]; f != nil {
		return f()
	}
	return nil
}

// Changes returns journal entries after seq, skipping those originated by
// excludeSite (the requesting peer already has them).
func (s *Store) Changes(ctx context.Context, after int64, limit int, excludeSite string) ([]Change, error) {
	if limit <= 0 || limit > 5000 {
		limit = 1000
	}
	rows, err := s.db.QueryContext(ctx, s.q(fmt.Sprintf(
		"SELECT seq, kind, id, version, site, deleted, body FROM changes WHERE seq>? AND site<>? ORDER BY seq LIMIT %d", limit)),
		after, excludeSite)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Change
	for rows.Next() {
		var c Change
		var del int
		var body string
		if err := rows.Scan(&c.Seq, &c.Kind, &c.ID, &c.Version, &c.Site, &del, &body); err != nil {
			return nil, err
		}
		c.Deleted = del == 1
		if c.Kind == "sqn" {
			body = strconv.Quote(body)
		}
		c.Body = json.RawMessage(body)
		out = append(out, c)
	}
	return out, rows.Err()
}

// LastSeq returns the highest journal sequence (the head of the feed).
func (s *Store) LastSeq(ctx context.Context) (int64, error) {
	var v sql.NullInt64
	err := s.db.QueryRowContext(ctx, "SELECT MAX(seq) FROM changes").Scan(&v)
	return v.Int64, err
}

// FirstSeq returns the oldest retained journal sequence.
func (s *Store) FirstSeq(ctx context.Context) (int64, error) {
	var v sql.NullInt64
	err := s.db.QueryRowContext(ctx, "SELECT MIN(seq) FROM changes").Scan(&v)
	return v.Int64, err
}

// ApplyChange applies a replicated change with last-writer-wins on the
// (version, site) pair. It reports whether local state changed.
func (s *Store) ApplyChange(ctx context.Context, c Change) (bool, error) {
	s.clock.Observe(c.Version)
	if c.Kind == "sqn" {
		var str string
		if err := json.Unmarshal(c.Body, &str); err != nil {
			return false, err
		}
		v, err := strconv.ParseUint(str, 10, 64)
		if err != nil {
			return false, err
		}
		return true, s.MergeSQN(ctx, c.ID, v)
	}
	mk := kinds[c.Kind]
	if mk == nil {
		return false, fmt.Errorf("store: unknown change kind %q", c.Kind)
	}
	d := mk()
	if err := json.Unmarshal(c.Body, d); err != nil {
		return false, err
	}
	if d.DocID() != c.ID {
		return false, fmt.Errorf("store: change id mismatch %q != %q", d.DocID(), c.ID)
	}
	applied := false
	if _, ok := ctx.Value(actorKey{}).(string); !ok {
		ctx = WithActor(ctx, "replication:"+c.Site)
	}
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var v int64
		var site string
		err := tx.QueryRowContext(ctx, s.q("SELECT version, site FROM docs WHERE kind=? AND id=?"), c.Kind, c.ID).Scan(&v, &site)
		if err == nil && (v > c.Version || (v == c.Version && site >= c.Site)) {
			return nil
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		applied = true
		return s.write(ctx, tx, d, c.Version, c.Site, c.Deleted, c.Body, false)
	})
	return applied, err
}

// Snapshot streams every document (including tombstones) and SQN as changes
// for bootstrapping a new or recovering site.
func (s *Store) Snapshot(ctx context.Context, fn func(Change) error) error {
	rows, err := s.db.QueryContext(ctx, "SELECT kind, id, version, site, deleted, body FROM docs ORDER BY kind, id")
	if err != nil {
		return err
	}
	for rows.Next() {
		var c Change
		var del int
		var body string
		if err := rows.Scan(&c.Kind, &c.ID, &c.Version, &c.Site, &del, &body); err != nil {
			rows.Close()
			return err
		}
		c.Deleted = del == 1
		c.Body = json.RawMessage(body)
		if err := fn(c); err != nil {
			rows.Close()
			return err
		}
	}
	rows.Close()
	rows, err = s.db.QueryContext(ctx, "SELECT imsi, sqn FROM auth_sqn")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var imsi string
		var v int64
		if err := rows.Scan(&imsi, &v); err != nil {
			return err
		}
		if err := fn(Change{Kind: "sqn", ID: imsi, Version: s.clock.Now(), Site: s.site, Body: json.RawMessage(strconv.Quote(strconv.FormatInt(v, 10)))}); err != nil {
			return err
		}
	}
	return rows.Err()
}

// Prune removes journal entries and tombstones older than the cutoff.
func (s *Store) Prune(ctx context.Context, cutoff time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, s.q("DELETE FROM changes WHERE ts<?"), cutoff.UnixMilli())
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	_, err = s.db.ExecContext(ctx, s.q("DELETE FROM docs WHERE deleted=1 AND updated_at<?"), cutoff.UnixMilli())
	return n, err
}

// --- Typed lookups ----------------------------------------------------------

// Subscriber loads a subscriber by IMSI.
func (s *Store) Subscriber(ctx context.Context, imsi string) (*model.Subscriber, error) {
	return Get[model.Subscriber](ctx, s, imsi)
}

// Member loads a member by id.
func (s *Store) Member(ctx context.Context, id string) (*model.Member, error) {
	return Get[model.Member](ctx, s, id)
}

func (s *Store) subscriberByKey(ctx context.Context, kind, key string) (*model.Subscriber, error) {
	k, id, err := s.Owner(ctx, kind, key)
	if err != nil {
		return nil, err
	}
	if k != model.KindSubscriber {
		return nil, ErrNotFound
	}
	return s.Subscriber(ctx, id)
}

// SubscriberByMSISDN resolves an MSISDN or additional MSISDN.
func (s *Store) SubscriberByMSISDN(ctx context.Context, msisdn string) (*model.Subscriber, error) {
	return s.subscriberByKey(ctx, "msisdn", strings.TrimPrefix(msisdn, "+"))
}

// SubscriberByIMPI resolves an IMS private identity.
func (s *Store) SubscriberByIMPI(ctx context.Context, impi string) (*model.Subscriber, error) {
	return s.subscriberByKey(ctx, "impi", strings.ToLower(impi))
}

// SubscriberByIMPU resolves an IMS public identity, including tel URIs
// mapped through the MSISDN.
func (s *Store) SubscriberByIMPU(ctx context.Context, impu string) (*model.Subscriber, error) {
	sub, err := s.subscriberByKey(ctx, "impu", model.NormalizeIMPU(impu))
	if err == nil || !errors.Is(err, ErrNotFound) {
		return sub, err
	}
	l := strings.ToLower(impu)
	if strings.HasPrefix(l, "tel:") {
		if sub, err := s.SubscriberByMSISDN(ctx, strings.TrimPrefix(strings.SplitN(impu[4:], ";", 2)[0], "+")); err == nil {
			return sub, nil
		}
	}
	// A number spelt the other way: sip:+447700900123@d for a subscriber
	// provisioned as sip:447700900123@d, and the reverse.
	if alt := model.AlternateIMPU(impu); alt != "" {
		if sub, err := s.subscriberByKey(ctx, "impu", model.NormalizeIMPU(alt)); err == nil {
			return sub, nil
		}
	}
	if sub, err := s.subscriberByWildcard(ctx, impu); err == nil {
		return sub, nil
	}
	return nil, ErrNotFound
}

// MemberByPLMN resolves the member owning a PLMN (MCC+MNC digits).
func (s *Store) MemberByPLMN(ctx context.Context, plmn string) (*model.Member, error) {
	_, id, err := s.Owner(ctx, "plmn", plmn)
	if err != nil {
		return nil, err
	}
	return s.Member(ctx, id)
}

// MemberByRealm resolves a member by Diameter realm or IMS domain.
func (s *Store) MemberByRealm(ctx context.Context, realm string) (*model.Member, error) {
	realm = strings.ToLower(realm)
	for _, kk := range []string{"realm", "ims_domain"} {
		if _, id, err := s.Owner(ctx, kk, realm); err == nil {
			return s.Member(ctx, id)
		}
	}
	return nil, ErrNotFound
}

// EPSState loads the EPS serving state (nil, nil when absent).
func (s *Store) EPSState(ctx context.Context, imsi string) (*model.EPSState, error) {
	st, err := Get[model.EPSState](ctx, s, imsi)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	return st, err
}

// IMSState loads the IMS registration state (nil, nil when absent).
func (s *Store) IMSState(ctx context.Context, imsi string) (*model.IMSState, error) {
	st, err := Get[model.IMSState](ctx, s, imsi)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	return st, err
}

type wildcardEntry struct {
	re    *regexp.Regexp
	owner string
	raw   string
}

type wildcardCache struct {
	at      time.Time
	entries []wildcardEntry
}

// subscriberByWildcard matches an identity against every wildcarded IMPU
// and PSI (compiled patterns are cached for a few seconds).
func (s *Store) subscriberByWildcard(ctx context.Context, impu string) (*model.Subscriber, error) {
	c, _ := s.wildcards.Load().(*wildcardCache)
	if c == nil || time.Since(c.at) > 5*time.Second {
		keys, err := s.Keys(ctx, "impu_wildcard")
		if err != nil {
			return nil, err
		}
		c = &wildcardCache{at: time.Now()}
		for pattern, owner := range keys {
			if re, err := model.WildcardRegexp(pattern); err == nil {
				c.entries = append(c.entries, wildcardEntry{re: re, owner: owner, raw: pattern})
			}
		}
		sort.Slice(c.entries, func(i, j int) bool { return len(c.entries[i].raw) > len(c.entries[j].raw) })
		s.wildcards.Store(c)
	}
	for _, e := range c.entries {
		if e.raw == impu || e.re.MatchString(impu) {
			return s.Subscriber(ctx, e.owner)
		}
	}
	return nil, ErrNotFound
}
