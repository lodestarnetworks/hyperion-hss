package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/model"
)

// historyKinds are the provisioning documents whose every change is kept
// for review and rollback. Serving state and policy sessions change on
// every attach and are left out.
var historyKinds = map[string]bool{
	model.KindMember: true, model.KindSubscriber: true, model.KindSecret: true, model.KindAPN: true,
	model.KindIMSProfile: true, model.KindRoaming: true, model.KindEquipment: true, model.KindSIM: true,
	model.KindChargingRule: true, model.KindUser: true, model.KindAPIKey: true, model.KindShRepository: true,
	model.KindUSSDRoute: true, model.KindWebhook: true, model.KindUsagePolicy: true,
}

// Tracked reports whether changes to kind are kept in the history.
func Tracked(kind string) bool { return historyKinds[kind] }

type actorKey struct{}

// WithActor attributes store writes made with ctx to an account or process.
func WithActor(ctx context.Context, actor string) context.Context {
	return context.WithValue(ctx, actorKey{}, actor)
}

func actorOf(ctx context.Context) string {
	if v, ok := ctx.Value(actorKey{}).(string); ok && v != "" {
		return v
	}
	return "system"
}

// HistoryEntry is one recorded provisioning change.
type HistoryEntry struct {
	Seq      int64           `json:"seq"`
	Time     time.Time       `json:"time"`
	Actor    string          `json:"actor"`
	Site     string          `json:"site"`
	Kind     string          `json:"kind"`
	ID       string          `json:"id"`
	MemberID string          `json:"member_id,omitempty"`
	Op       string          `json:"op"` // create | update | delete
	Before   json.RawMessage `json:"before,omitempty"`
	After    json.RawMessage `json:"after,omitempty"`
}

// metaFields change on every write or sign-in and are not provisioning changes.
var metaFields = []string{"created_at", "updated_at", "version", "site", "last_login", "last_used"}

// SameContent compares two document bodies ignoring version metadata.
func SameContent(a, b json.RawMessage) bool {
	if len(a) == 0 || len(b) == 0 {
		return len(a) == len(b)
	}
	var ma, mb map[string]any
	if json.Unmarshal(a, &ma) != nil || json.Unmarshal(b, &mb) != nil {
		return string(a) == string(b)
	}
	for _, k := range metaFields {
		delete(ma, k)
		delete(mb, k)
	}
	return reflect.DeepEqual(ma, mb)
}

func (s *Store) recordHistory(ctx context.Context, tx *sql.Tx, kind, id, member string, deleted bool, body []byte) error {
	if !historyKinds[kind] {
		return nil
	}
	var old string
	var oldDel int
	var before json.RawMessage
	err := tx.QueryRowContext(ctx, s.q("SELECT body, deleted FROM docs WHERE kind=? AND id=?"), kind, id).Scan(&old, &oldDel)
	switch {
	case err == nil && oldDel == 0:
		before = json.RawMessage(old)
	case err != nil && !errors.Is(err, sql.ErrNoRows):
		return err
	}
	op := "update"
	var after json.RawMessage
	switch {
	case deleted && before == nil:
		return nil
	case deleted:
		op = "delete"
	case before == nil:
		op, after = "create", body
	default:
		after = body
		if SameContent(before, after) {
			return nil
		}
	}
	_, err = tx.ExecContext(ctx, s.q(`INSERT INTO history (ts, actor, site, kind, id, member_id, op, old_body, new_body)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`), time.Now().UnixMilli(), actorOf(ctx), s.site, kind, id, member, op,
		nullable(before), nullable(after))
	return err
}

func nullable(b json.RawMessage) any {
	if b == nil {
		return nil
	}
	return string(b)
}

// HistoryFilter selects history entries.
type HistoryFilter struct {
	Kind, ID string
	Members  []string // restrict to these members ("" = federation-wide entries)
	Before   int64
	Limit    int
}

const historyCols = "seq, ts, actor, site, kind, id, member_id, op, old_body, new_body"

func scanHistory(row interface{ Scan(...any) error }) (*HistoryEntry, error) {
	var e HistoryEntry
	var ts int64
	var before, after sql.NullString
	if err := row.Scan(&e.Seq, &ts, &e.Actor, &e.Site, &e.Kind, &e.ID, &e.MemberID, &e.Op, &before, &after); err != nil {
		return nil, err
	}
	e.Time = time.UnixMilli(ts).UTC()
	if before.Valid {
		e.Before = json.RawMessage(before.String)
	}
	if after.Valid {
		e.After = json.RawMessage(after.String)
	}
	return &e, nil
}

// History returns entries newest first.
func (s *Store) History(ctx context.Context, f HistoryFilter) ([]*HistoryEntry, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	w, args := []string{"1=1"}, []any{}
	if f.Kind != "" {
		w, args = append(w, "kind=?"), append(args, f.Kind)
	}
	if f.ID != "" {
		w, args = append(w, "id=?"), append(args, f.ID)
	}
	if f.Members != nil {
		ph := strings.TrimSuffix(strings.Repeat("?,", len(f.Members)), ",")
		if ph == "" {
			return nil, nil
		}
		w = append(w, "member_id IN ("+ph+")")
		for _, m := range f.Members {
			args = append(args, m)
		}
	}
	if f.Before > 0 {
		w, args = append(w, "seq<?"), append(args, f.Before)
	}
	rows, err := s.db.QueryContext(ctx, s.q(fmt.Sprintf("SELECT %s FROM history WHERE %s ORDER BY seq DESC LIMIT %d", historyCols, strings.Join(w, " AND "), f.Limit)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*HistoryEntry
	for rows.Next() {
		e, err := scanHistory(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// HistoryEntryBySeq loads one entry.
func (s *Store) HistoryEntryBySeq(ctx context.Context, seq int64) (*HistoryEntry, error) {
	e, err := scanHistory(s.db.QueryRowContext(ctx, s.q("SELECT "+historyCols+" FROM history WHERE seq=?"), seq))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return e, err
}

// PruneHistory removes entries older than the cutoff.
func (s *Store) PruneHistory(ctx context.Context, cutoff time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, s.q("DELETE FROM history WHERE ts<?"), cutoff.UnixMilli())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// CurrentBody returns a document's stored body, or false when it does not exist.
func (s *Store) CurrentBody(ctx context.Context, kind, id string) (json.RawMessage, bool, error) {
	var body string
	err := s.db.QueryRowContext(ctx, s.q("SELECT body FROM docs WHERE kind=? AND id=? AND deleted=0"), kind, id).Scan(&body)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	return json.RawMessage(body), err == nil, err
}
