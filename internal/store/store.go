// Package store persists HSS documents in SQLite (embedded, default) or
// PostgreSQL-compatible databases (PostgreSQL, CockroachDB, YugabyteDB).
//
// Every document is versioned with a hybrid logical clock and, when
// journaling is enabled, recorded in a change feed that peer sites pull for
// active-active multi-site replication with last-writer-wins resolution.
// Authentication sequence numbers use a conflict-free max-merge.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib" // PostgreSQL driver
	_ "modernc.org/sqlite"             // pure-Go SQLite driver

	"lodestarnetworks.co.uk/hyperion/internal/model"
	"lodestarnetworks.co.uk/hyperion/internal/secret"
)

// ErrNotFound is returned when a document does not exist.
var ErrNotFound = errors.New("store: not found")

// ConflictError reports a unique secondary key already owned by another document.
type ConflictError struct {
	KeyKind, Key, OwnerKind, OwnerID string
}

func (e *ConflictError) Error() string {
	return fmt.Sprintf("%s %q is already assigned to %s %s", e.KeyKind, e.Key, e.OwnerKind, e.OwnerID)
}

// Options configure a store.
type Options struct {
	Driver  string // sqlite | postgres
	DSN     string
	Site    string
	Sealer  *secret.Sealer
	Journal bool
}

// Store is the persistence layer.
type Store struct {
	db      *sql.DB
	pg      bool
	site    string
	clock   *HLC
	sealer  *secret.Sealer
	journal bool
	qcache  sync.Map
	// wildcards caches compiled wildcarded IMPU and PSI patterns.
	wildcards atomic.Value
}

// HLC is a hybrid logical clock producing strictly increasing versions.
type HLC struct {
	mu   sync.Mutex
	last int64
}

// Now returns a version greater than any previously issued or observed.
func (c *HLC) Now() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := time.Now().UnixNano()
	if t <= c.last {
		t = c.last + 1
	}
	c.last = t
	return t
}

// Observe advances the clock past a remote version.
func (c *HLC) Observe(v int64) {
	c.mu.Lock()
	if v > c.last {
		c.last = v
	}
	c.mu.Unlock()
}

const schemaSQLite = `
CREATE TABLE IF NOT EXISTS docs (
  kind TEXT NOT NULL, id TEXT NOT NULL, member_id TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT '', search TEXT NOT NULL DEFAULT '',
  version BIGINT NOT NULL, site TEXT NOT NULL DEFAULT '', deleted INTEGER NOT NULL DEFAULT 0,
  updated_at BIGINT NOT NULL, body TEXT NOT NULL, PRIMARY KEY (kind, id));
CREATE INDEX IF NOT EXISTS docs_member ON docs(kind, member_id, deleted);
CREATE INDEX IF NOT EXISTS docs_status ON docs(kind, status);
CREATE TABLE IF NOT EXISTS doc_keys (key_kind TEXT NOT NULL, key TEXT NOT NULL,
  owner_kind TEXT NOT NULL, owner_id TEXT NOT NULL, PRIMARY KEY (key_kind, key));
CREATE INDEX IF NOT EXISTS doc_keys_owner ON doc_keys(owner_kind, owner_id);
CREATE TABLE IF NOT EXISTS auth_sqn (imsi TEXT PRIMARY KEY, sqn BIGINT NOT NULL, updated_at BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS changes (seq INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, id TEXT NOT NULL,
  version BIGINT NOT NULL, site TEXT NOT NULL, deleted INTEGER NOT NULL, ts BIGINT NOT NULL, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY AUTOINCREMENT, ts BIGINT NOT NULL, actor TEXT NOT NULL,
  member_id TEXT NOT NULL, action TEXT NOT NULL, entity TEXT NOT NULL, entity_id TEXT NOT NULL,
  detail TEXT NOT NULL, site TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS audit_member ON audit(member_id, id);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS history (seq INTEGER PRIMARY KEY AUTOINCREMENT, ts BIGINT NOT NULL, actor TEXT NOT NULL,
  site TEXT NOT NULL, kind TEXT NOT NULL, id TEXT NOT NULL, member_id TEXT NOT NULL, op TEXT NOT NULL,
  old_body TEXT, new_body TEXT);
CREATE INDEX IF NOT EXISTS history_doc ON history(kind, id, seq);
CREATE INDEX IF NOT EXISTS history_member ON history(member_id, seq);
CREATE TABLE IF NOT EXISTS tac_db (tac TEXT PRIMARY KEY, make TEXT NOT NULL, model TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS imei_history (imsi TEXT NOT NULL, imei TEXT NOT NULL, sv TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT '', first_seen BIGINT NOT NULL, last_seen BIGINT NOT NULL,
  seen BIGINT NOT NULL DEFAULT 1, PRIMARY KEY (imsi, imei));
CREATE INDEX IF NOT EXISTS imei_history_imei ON imei_history(imei);
CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY AUTOINCREMENT, ts BIGINT NOT NULL, type TEXT NOT NULL,
  imsi TEXT NOT NULL DEFAULT '', member_id TEXT NOT NULL DEFAULT '', iface TEXT NOT NULL DEFAULT '',
  node TEXT NOT NULL DEFAULT '', result TEXT NOT NULL DEFAULT '', site TEXT NOT NULL DEFAULT '', data TEXT);
CREATE INDEX IF NOT EXISTS events_imsi ON events(imsi, seq);
CREATE INDEX IF NOT EXISTS events_member ON events(member_id, seq);
`

// Open connects to the database and applies the schema.
func Open(ctx context.Context, o Options) (*Store, error) {
	s := &Store{site: o.Site, clock: &HLC{}, sealer: o.Sealer, journal: o.Journal}
	var err error
	switch o.Driver {
	case "", "sqlite":
		dsn := o.DSN
		if dsn == "" {
			dsn = "hss.db"
		}
		// A new database file is created owner-only: besides sealed keys it
		// holds every subscriber record.
		if path, _, _ := strings.Cut(strings.TrimPrefix(dsn, "file:"), "?"); path != "" && !strings.HasPrefix(path, ":memory:") {
			if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
				if f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600); err == nil {
					f.Close()
				}
			}
		}
		if !strings.Contains(dsn, "_pragma") {
			sep := "?"
			if strings.Contains(dsn, "?") {
				sep = "&"
			}
			dsn += sep + "_pragma=journal_mode(WAL)&_pragma=busy_timeout(10000)&_pragma=synchronous(NORMAL)&_txlock=immediate"
		}
		if !strings.HasPrefix(dsn, "file:") && !strings.HasPrefix(dsn, ":memory:") {
			dsn = "file:" + dsn
		}
		s.db, err = sql.Open("sqlite", dsn)
		if err == nil {
			s.db.SetMaxOpenConns(8)
		}
	case "postgres", "pgx", "postgresql", "cockroachdb", "yugabytedb":
		s.pg = true
		s.db, err = sql.Open("pgx", o.DSN)
		if err == nil {
			s.db.SetMaxOpenConns(32)
			s.db.SetConnMaxIdleTime(5 * time.Minute)
		}
	default:
		return nil, fmt.Errorf("store: unknown driver %q", o.Driver)
	}
	if err != nil {
		return nil, err
	}
	if err := s.db.PingContext(ctx); err != nil {
		return nil, fmt.Errorf("store: connect: %w", err)
	}
	schema := schemaSQLite
	if s.pg {
		schema = strings.ReplaceAll(schema, "INTEGER PRIMARY KEY AUTOINCREMENT", "BIGSERIAL PRIMARY KEY")
	}
	for _, stmt := range strings.Split(schema, ";") {
		if strings.TrimSpace(stmt) == "" {
			continue
		}
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return nil, fmt.Errorf("store: schema: %w", err)
		}
	}
	var maxV sql.NullInt64
	_ = s.db.QueryRowContext(ctx, "SELECT MAX(version) FROM docs").Scan(&maxV)
	s.clock.Observe(maxV.Int64)
	return s, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// Site returns the local site identifier.
func (s *Store) Site() string { return s.site }

// Clock exposes the version clock.
func (s *Store) Clock() *HLC { return s.clock }

// Ping checks database connectivity.
func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

// Driver returns "postgres" or "sqlite".
func (s *Store) Driver() string {
	if s.pg {
		return "postgres"
	}
	return "sqlite"
}

// q rewrites ? placeholders to $n for PostgreSQL.
func (s *Store) q(query string) string {
	if !s.pg {
		return query
	}
	if v, ok := s.qcache.Load(query); ok {
		return v.(string)
	}
	var b strings.Builder
	n := 0
	for i := 0; i < len(query); i++ {
		if query[i] == '?' {
			n++
			b.WriteString("$" + strconv.Itoa(n))
		} else {
			b.WriteByte(query[i])
		}
	}
	out := b.String()
	s.qcache.Store(query, out)
	return out
}

func (s *Store) tx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Put creates or replaces a document, stamping its metadata.
func (s *Store) Put(ctx context.Context, d model.Doc) error {
	m := d.DocMeta()
	now := time.Now().UTC()
	if m.CreatedAt.IsZero() {
		m.CreatedAt = now
	}
	m.UpdatedAt = now
	m.Version = s.clock.Now()
	m.Site = s.site
	body, err := json.Marshal(d)
	if err != nil {
		return err
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		return s.write(ctx, tx, d, m.Version, s.site, false, body, true)
	})
}

func (s *Store) write(ctx context.Context, tx *sql.Tx, d model.Doc, version int64, site string, deleted bool, body []byte, strict bool) error {
	kind, id := d.DocKind(), d.DocID()
	if err := s.recordHistory(ctx, tx, kind, id, d.DocMember(), deleted, body); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, s.q("DELETE FROM doc_keys WHERE owner_kind=? AND owner_id=?"), kind, id); err != nil {
		return err
	}
	if !deleted {
		for _, k := range d.DocKeys() {
			var ok, oid string
			err := tx.QueryRowContext(ctx, s.q("SELECT owner_kind, owner_id FROM doc_keys WHERE key_kind=? AND key=?"), k.Kind, k.Value).Scan(&ok, &oid)
			if err == nil {
				if strict {
					return &ConflictError{KeyKind: k.Kind, Key: k.Value, OwnerKind: ok, OwnerID: oid}
				}
				continue
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if _, err := tx.ExecContext(ctx, s.q("INSERT INTO doc_keys (key_kind, key, owner_kind, owner_id) VALUES (?, ?, ?, ?)"), k.Kind, k.Value, kind, id); err != nil {
				return err
			}
		}
	}
	_, err := tx.ExecContext(ctx, s.q(`INSERT INTO docs (kind, id, member_id, status, search, version, site, deleted, updated_at, body)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (kind, id) DO UPDATE SET member_id=excluded.member_id, status=excluded.status, search=excluded.search,
		version=excluded.version, site=excluded.site, deleted=excluded.deleted, updated_at=excluded.updated_at, body=excluded.body`),
		kind, id, d.DocMember(), d.DocStatus(), d.DocSearch(), version, site, b2i(deleted), time.Now().UnixMilli(), string(body))
	if err != nil {
		return err
	}
	if s.journal {
		_, err = tx.ExecContext(ctx, s.q("INSERT INTO changes (kind, id, version, site, deleted, ts, body) VALUES (?, ?, ?, ?, ?, ?, ?)"),
			kind, id, version, site, b2i(deleted), time.Now().UnixMilli(), string(body))
	}
	return err
}

// Delete tombstones a document so the deletion replicates.
func (s *Store) Delete(ctx context.Context, d model.Doc) error {
	v := s.clock.Now()
	return s.tx(ctx, func(tx *sql.Tx) error {
		body, _ := json.Marshal(d)
		return s.write(ctx, tx, d, v, s.site, true, body, false)
	})
}

// Get loads a document by id.
func Get[T any, PT interface {
	*T
	model.Doc
}](ctx context.Context, s *Store, id string) (PT, error) {
	kind := PT(new(T)).DocKind()
	var body string
	err := s.db.QueryRowContext(ctx, s.q("SELECT body FROM docs WHERE kind=? AND id=? AND deleted=0"), kind, id).Scan(&body)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	v := PT(new(T))
	if err := json.Unmarshal([]byte(body), v); err != nil {
		return nil, err
	}
	return v, nil
}

// Filter narrows list queries.
type Filter struct {
	Member  string
	Members []string // restrict to any of these (scoped principals)
	Status  string
	Search  string
	Limit   int
	Offset  int
}

func (s *Store) where(kind string, f Filter) (string, []any) {
	w := []string{"kind=?", "deleted=0"}
	args := []any{kind}
	if f.Member != "" {
		w = append(w, "member_id=?")
		args = append(args, f.Member)
	}
	if len(f.Members) > 0 {
		ph := strings.TrimSuffix(strings.Repeat("?,", len(f.Members)), ",")
		w = append(w, "member_id IN ("+ph+")")
		for _, m := range f.Members {
			args = append(args, m)
		}
	}
	if f.Status != "" {
		w = append(w, "status=?")
		args = append(args, f.Status)
	}
	if f.Search != "" {
		w = append(w, "search LIKE ?")
		args = append(args, "%"+strings.ToLower(f.Search)+"%")
	}
	return strings.Join(w, " AND "), args
}

// List returns matching documents ordered by id, and the total match count.
func List[T any, PT interface {
	*T
	model.Doc
}](ctx context.Context, s *Store, f Filter) ([]PT, int, error) {
	kind := PT(new(T)).DocKind()
	w, args := s.where(kind, f)
	var total int
	if err := s.db.QueryRowContext(ctx, s.q("SELECT COUNT(*) FROM docs WHERE "+w), args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	q := "SELECT body FROM docs WHERE " + w + " ORDER BY id"
	if f.Limit > 0 {
		q += fmt.Sprintf(" LIMIT %d OFFSET %d", f.Limit, f.Offset)
	}
	rows, err := s.db.QueryContext(ctx, s.q(q), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []PT
	for rows.Next() {
		var body string
		if err := rows.Scan(&body); err != nil {
			return nil, 0, err
		}
		v := PT(new(T))
		if err := json.Unmarshal([]byte(body), v); err == nil {
			out = append(out, v)
		}
	}
	return out, total, rows.Err()
}

// Owner resolves a unique secondary key to its owning document.
func (s *Store) Owner(ctx context.Context, keyKind, key string) (kind, id string, err error) {
	err = s.db.QueryRowContext(ctx, s.q("SELECT owner_kind, owner_id FROM doc_keys WHERE key_kind=? AND key=?"), keyKind, key).Scan(&kind, &id)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return
}

// Counts returns document counts grouped by member and status.
func (s *Store) Counts(ctx context.Context, kind string) (map[string]map[string]int, error) {
	rows, err := s.db.QueryContext(ctx, s.q("SELECT member_id, status, COUNT(*) FROM docs WHERE kind=? AND deleted=0 GROUP BY member_id, status"), kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]map[string]int{}
	for rows.Next() {
		var m, st string
		var n int
		if err := rows.Scan(&m, &st, &n); err != nil {
			return nil, err
		}
		if out[m] == nil {
			out[m] = map[string]int{}
		}
		out[m][st] = n
	}
	return out, rows.Err()
}

// Keys lists secondary keys of a kind owned by members' documents with a
// prefix, used for numbering utilisation.
func (s *Store) Keys(ctx context.Context, keyKind string) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, s.q("SELECT key, owner_id FROM doc_keys WHERE key_kind=?"), keyKind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, o string
		if err := rows.Scan(&k, &o); err != nil {
			return nil, err
		}
		out[k] = o
	}
	return out, rows.Err()
}

// --- Secrets -------------------------------------------------------------

// PutSecrets seals and stores subscriber key material.
func (s *Store) PutSecrets(ctx context.Context, memberID string, sec *model.Secrets) error {
	if s.sealer == nil {
		return errors.New("store: no master key configured for sealing secrets")
	}
	plain, err := json.Marshal(sec)
	if err != nil {
		return err
	}
	doc := &model.SecretDoc{IMSI: sec.IMSI, MemberID: memberID, Sealed: s.sealer.Seal(plain, []byte(sec.IMSI))}
	if old, err := Get[model.SecretDoc](ctx, s, sec.IMSI); err == nil {
		doc.CreatedAt = old.CreatedAt
	}
	return s.Put(ctx, doc)
}

// GetSecrets loads and unseals subscriber key material.
func (s *Store) GetSecrets(ctx context.Context, imsi string) (*model.Secrets, error) {
	d, err := Get[model.SecretDoc](ctx, s, imsi)
	if err != nil {
		return nil, err
	}
	if s.sealer == nil {
		return nil, errors.New("store: no master key configured")
	}
	plain, err := s.sealer.Open(d.Sealed, []byte(imsi))
	if err != nil {
		return nil, err
	}
	var sec model.Secrets
	return &sec, json.Unmarshal(plain, &sec)
}

// --- Authentication sequence numbers --------------------------------------

const sqnMask = int64(0xffffffffffff)

// AdvanceSQN atomically reserves n sequence numbers with array index ind and
// returns the last one (TS 33.102 Annex C: SQN = SEQ || IND).
func (s *Store) AdvanceSQN(ctx context.Context, imsi string, n int, ind uint32, indBits uint) (uint64, error) {
	initial := ((int64(n) << indBits) | int64(ind)) & sqnMask
	var last int64
	err := s.db.QueryRowContext(ctx, s.q(`INSERT INTO auth_sqn (imsi, sqn, updated_at) VALUES (?, ?, ?)
		ON CONFLICT (imsi) DO UPDATE SET sqn = (((((auth_sqn.sqn >> ?) + ?) << ?) | ?) & ?), updated_at = excluded.updated_at
		RETURNING sqn`),
		imsi, initial, time.Now().UnixMilli(), int64(indBits), int64(n), int64(indBits), int64(ind), sqnMask).Scan(&last)
	if err != nil {
		return 0, err
	}
	s.journalSQN(ctx, imsi, last)
	return uint64(last), nil
}

// SetSQN overwrites the sequence number (re-synchronisation or admin reset).
func (s *Store) SetSQN(ctx context.Context, imsi string, sqn uint64) error {
	_, err := s.db.ExecContext(ctx, s.q(`INSERT INTO auth_sqn (imsi, sqn, updated_at) VALUES (?, ?, ?)
		ON CONFLICT (imsi) DO UPDATE SET sqn = excluded.sqn, updated_at = excluded.updated_at`),
		imsi, int64(sqn)&sqnMask, time.Now().UnixMilli())
	if err == nil {
		s.journalSQN(ctx, imsi, int64(sqn))
	}
	return err
}

// MergeSQN applies a replicated SQN with max-merge semantics.
func (s *Store) MergeSQN(ctx context.Context, imsi string, sqn uint64) error {
	_, err := s.db.ExecContext(ctx, s.q(`INSERT INTO auth_sqn (imsi, sqn, updated_at) VALUES (?, ?, ?)
		ON CONFLICT (imsi) DO UPDATE SET sqn = CASE WHEN excluded.sqn > auth_sqn.sqn THEN excluded.sqn ELSE auth_sqn.sqn END,
		updated_at = excluded.updated_at`), imsi, int64(sqn)&sqnMask, time.Now().UnixMilli())
	return err
}

// GetSQN returns the current sequence number (0 if never used).
func (s *Store) GetSQN(ctx context.Context, imsi string) (uint64, error) {
	var v int64
	err := s.db.QueryRowContext(ctx, s.q("SELECT sqn FROM auth_sqn WHERE imsi=?"), imsi).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return uint64(v), err
}

func (s *Store) journalSQN(ctx context.Context, imsi string, v int64) {
	if !s.journal {
		return
	}
	_, _ = s.db.ExecContext(ctx, s.q("INSERT INTO changes (kind, id, version, site, deleted, ts, body) VALUES (?, ?, ?, ?, 0, ?, ?)"),
		"sqn", imsi, s.clock.Now(), s.site, time.Now().UnixMilli(), strconv.FormatInt(v, 10))
}

// --- Audit and metadata ----------------------------------------------------

// Audit appends an audit entry.
func (s *Store) Audit(ctx context.Context, e model.AuditEntry) {
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	_, _ = s.db.ExecContext(ctx, s.q("INSERT INTO audit (ts, actor, member_id, action, entity, entity_id, detail, site) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"),
		e.Time.UnixMilli(), e.Actor, e.MemberID, e.Action, e.Entity, e.EntityID, e.Detail, s.site)
}

// AuditLog returns recent audit entries, optionally scoped to a member.
func (s *Store) AuditLog(ctx context.Context, member string, limit int, before int64) ([]model.AuditEntry, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	q := "SELECT id, ts, actor, member_id, action, entity, entity_id, detail, site FROM audit WHERE 1=1"
	var args []any
	if member != "" {
		q += " AND member_id=?"
		args = append(args, member)
	}
	if before > 0 {
		q += " AND id<?"
		args = append(args, before)
	}
	q += fmt.Sprintf(" ORDER BY id DESC LIMIT %d", limit)
	rows, err := s.db.QueryContext(ctx, s.q(q), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.AuditEntry
	for rows.Next() {
		var e model.AuditEntry
		var ts int64
		if err := rows.Scan(&e.ID, &ts, &e.Actor, &e.MemberID, &e.Action, &e.Entity, &e.EntityID, &e.Detail, &e.Site); err != nil {
			return nil, err
		}
		e.Time = time.UnixMilli(ts).UTC()
		out = append(out, e)
	}
	return out, rows.Err()
}

// GetMeta reads a metadata value.
func (s *Store) GetMeta(ctx context.Context, k string) (string, error) {
	var v string
	err := s.db.QueryRowContext(ctx, s.q("SELECT v FROM meta WHERE k=?"), k).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return v, err
}

// SetMeta writes a metadata value.
func (s *Store) SetMeta(ctx context.Context, k, v string) error {
	_, err := s.db.ExecContext(ctx, s.q("INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v"), k, v)
	return err
}
