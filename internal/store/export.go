package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/model"
)

// ExportDocs streams every live document, ordered by kind and id.
func (s *Store) ExportDocs(ctx context.Context, fn func(kind, id string, body json.RawMessage) error) error {
	rows, err := s.db.QueryContext(ctx, "SELECT kind, id, body FROM docs WHERE deleted=0 ORDER BY kind, id")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var kind, id, body string
		if err := rows.Scan(&kind, &id, &body); err != nil {
			return err
		}
		if err := fn(kind, id, json.RawMessage(body)); err != nil {
			return err
		}
	}
	return rows.Err()
}

// ExportSQNs streams every authentication sequence number.
func (s *Store) ExportSQNs(ctx context.Context, fn func(imsi string, sqn uint64) error) error {
	rows, err := s.db.QueryContext(ctx, "SELECT imsi, sqn FROM auth_sqn ORDER BY imsi")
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
		if err := fn(imsi, uint64(v)); err != nil {
			return err
		}
	}
	return rows.Err()
}

// ExportMeta streams every metadata value.
func (s *Store) ExportMeta(ctx context.Context, fn func(k, v string) error) error {
	rows, err := s.db.QueryContext(ctx, "SELECT k, v FROM meta ORDER BY k")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return err
		}
		if err := fn(k, v); err != nil {
			return err
		}
	}
	return rows.Err()
}

// ExportAudit streams the audit log oldest first.
func (s *Store) ExportAudit(ctx context.Context, fn func(model.AuditEntry) error) error {
	rows, err := s.db.QueryContext(ctx, "SELECT ts, actor, member_id, action, entity, entity_id, detail, site FROM audit ORDER BY id")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var e model.AuditEntry
		var ts int64
		if err := rows.Scan(&ts, &e.Actor, &e.MemberID, &e.Action, &e.Entity, &e.EntityID, &e.Detail, &e.Site); err != nil {
			return err
		}
		e.Time = time.UnixMilli(ts).UTC()
		if err := fn(e); err != nil {
			return err
		}
	}
	return rows.Err()
}

// ImportAudit inserts an audit entry keeping its original time and site.
func (s *Store) ImportAudit(ctx context.Context, e model.AuditEntry) error {
	site := e.Site
	if site == "" {
		site = s.site
	}
	_, err := s.db.ExecContext(ctx, s.q("INSERT INTO audit (ts, actor, member_id, action, entity, entity_id, detail, site) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"),
		e.Time.UnixMilli(), e.Actor, e.MemberID, e.Action, e.Entity, e.EntityID, e.Detail, site)
	return err
}

// Empty reports whether the store holds no documents.
func (s *Store) Empty(ctx context.Context) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM docs WHERE deleted=0").Scan(&n)
	return n == 0, err
}

// Wipe deletes every document, key, sequence number, journal, history and
// audit entry. It is used by an offline full restore.
func (s *Store) Wipe(ctx context.Context) error {
	for _, t := range []string{"doc_keys", "docs", "auth_sqn", "changes", "history", "audit", "meta", "tac_db", "imei_history"} {
		if _, err := s.db.ExecContext(ctx, "DELETE FROM "+t); err != nil {
			return err
		}
	}
	return nil
}

// Unseal opens a stored secret document with this store's master key.
func (s *Store) Unseal(d *model.SecretDoc) (*model.Secrets, error) {
	if s.sealer == nil {
		return nil, errors.New("store: no master key configured")
	}
	plain, err := s.sealer.Open(d.Sealed, []byte(d.IMSI))
	if err != nil {
		return nil, err
	}
	var sec model.Secrets
	return &sec, json.Unmarshal(plain, &sec)
}
