package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// TAC is a type allocation code entry of the device database.
type TAC struct {
	TAC   string `json:"tac"`
	Make  string `json:"make"`
	Model string `json:"model"`
}

// PutTACs upserts device database entries in one transaction.
func (s *Store) PutTACs(ctx context.Context, rows []TAC) (int, error) {
	n := 0
	err := s.tx(ctx, func(tx *sql.Tx) error {
		stmt, err := tx.PrepareContext(ctx, s.q(`INSERT INTO tac_db (tac, make, model) VALUES (?, ?, ?)
			ON CONFLICT (tac) DO UPDATE SET make = excluded.make, model = excluded.model`))
		if err != nil {
			return err
		}
		defer stmt.Close()
		for _, r := range rows {
			if len(r.TAC) != 8 || strings.Trim(r.TAC, "0123456789") != "" {
				continue
			}
			if _, err := stmt.ExecContext(ctx, r.TAC, r.Make, r.Model); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	return n, err
}

// LookupTAC resolves the make and model of an IMEI or TAC.
func (s *Store) LookupTAC(ctx context.Context, imeiOrTAC string) (*TAC, error) {
	if len(imeiOrTAC) < 8 {
		return nil, ErrNotFound
	}
	t := TAC{TAC: imeiOrTAC[:8]}
	err := s.db.QueryRowContext(ctx, s.q("SELECT make, model FROM tac_db WHERE tac=?"), t.TAC).Scan(&t.Make, &t.Model)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &t, err
}

// SearchTACs finds devices by TAC prefix, make or model.
func (s *Store) SearchTACs(ctx context.Context, q string, limit, offset int) ([]TAC, int, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	w, args := "1=1", []any{}
	if q = strings.TrimSpace(q); q != "" {
		w = "(tac LIKE ? OR LOWER(make) LIKE ? OR LOWER(model) LIKE ?)"
		like := "%" + strings.ToLower(q) + "%"
		args = append(args, q+"%", like, like)
	}
	var total int
	if err := s.db.QueryRowContext(ctx, s.q("SELECT COUNT(*) FROM tac_db WHERE "+w), args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, s.q(fmt.Sprintf("SELECT tac, make, model FROM tac_db WHERE %s ORDER BY tac LIMIT %d OFFSET %d", w, limit, offset)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []TAC{}
	for rows.Next() {
		var t TAC
		if err := rows.Scan(&t.TAC, &t.Make, &t.Model); err != nil {
			return nil, 0, err
		}
		out = append(out, t)
	}
	return out, total, rows.Err()
}

// ExportTACs streams the device database.
func (s *Store) ExportTACs(ctx context.Context, fn func(TAC) error) error {
	rows, err := s.db.QueryContext(ctx, "SELECT tac, make, model FROM tac_db ORDER BY tac")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var t TAC
		if err := rows.Scan(&t.TAC, &t.Make, &t.Model); err != nil {
			return err
		}
		if err := fn(t); err != nil {
			return err
		}
	}
	return rows.Err()
}

// IMEISighting records that a subscriber used a device.
type IMEISighting struct {
	IMSI      string    `json:"imsi"`
	IMEI      string    `json:"imei"`
	SV        string    `json:"sv,omitempty"`
	Source    string    `json:"source"` // s6a | s13 | gsup | 5g
	Status    string    `json:"status,omitempty"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Seen      int64     `json:"seen"`
	Make      string    `json:"make,omitempty"`
	Model     string    `json:"model,omitempty"`
}

// NormalizeIMEI returns the 14-digit IMEI (without check digit or software
// version) and the software version when the input was an IMEISV.
func NormalizeIMEI(imei, sv string) (string, string) {
	imei = strings.TrimSpace(imei)
	switch len(imei) {
	case 16: // IMEISV
		if sv == "" {
			sv = imei[14:]
		}
		imei = imei[:14]
	case 15:
		imei = imei[:14]
	}
	return imei, sv
}

// SeenIMEI records an IMSI and IMEI pairing.
func (s *Store) SeenIMEI(ctx context.Context, x IMEISighting) error {
	x.IMEI, x.SV = NormalizeIMEI(x.IMEI, x.SV)
	if x.IMSI == "" || len(x.IMEI) < 8 {
		return nil
	}
	now := x.LastSeen
	if now.IsZero() {
		now = time.Now().UTC()
	}
	first := x.FirstSeen
	if first.IsZero() {
		first = now
	}
	seen := x.Seen
	if seen <= 0 {
		seen = 1
	}
	_, err := s.db.ExecContext(ctx, s.q(`INSERT INTO imei_history (imsi, imei, sv, source, status, first_seen, last_seen, seen)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (imsi, imei) DO UPDATE SET sv = CASE WHEN excluded.sv = '' THEN imei_history.sv ELSE excluded.sv END,
		source = excluded.source, status = CASE WHEN excluded.status = '' THEN imei_history.status ELSE excluded.status END,
		last_seen = excluded.last_seen, seen = imei_history.seen + 1`),
		x.IMSI, x.IMEI, x.SV, x.Source, x.Status, first.UnixMilli(), now.UnixMilli(), seen)
	return err
}

// IMEIHistory lists sightings for an IMSI or an IMEI, newest first, with
// the device make and model when the TAC is known.
func (s *Store) IMEIHistory(ctx context.Context, imsi, imei string, limit int) ([]IMEISighting, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	w, args := "1=1", []any{}
	if imsi != "" {
		w, args = w+" AND h.imsi=?", append(args, imsi)
	}
	if imei != "" {
		n, _ := NormalizeIMEI(imei, "")
		w, args = w+" AND h.imei=?", append(args, n)
	}
	rows, err := s.db.QueryContext(ctx, s.q(fmt.Sprintf(`SELECT h.imsi, h.imei, h.sv, h.source, h.status, h.first_seen, h.last_seen, h.seen,
		COALESCE(t.make, ''), COALESCE(t.model, '') FROM imei_history h LEFT JOIN tac_db t ON t.tac = SUBSTR(h.imei, 1, 8)
		WHERE %s ORDER BY h.last_seen DESC LIMIT %d`, w, limit)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []IMEISighting{}
	for rows.Next() {
		var x IMEISighting
		var first, last int64
		if err := rows.Scan(&x.IMSI, &x.IMEI, &x.SV, &x.Source, &x.Status, &first, &last, &x.Seen, &x.Make, &x.Model); err != nil {
			return nil, err
		}
		x.FirstSeen, x.LastSeen = time.UnixMilli(first).UTC(), time.UnixMilli(last).UTC()
		out = append(out, x)
	}
	return out, rows.Err()
}

// ExportIMEIHistory streams every sighting.
func (s *Store) ExportIMEIHistory(ctx context.Context, fn func(IMEISighting) error) error {
	rows, err := s.db.QueryContext(ctx, "SELECT imsi, imei, sv, source, status, first_seen, last_seen, seen FROM imei_history ORDER BY imsi, imei")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var x IMEISighting
		var first, last int64
		if err := rows.Scan(&x.IMSI, &x.IMEI, &x.SV, &x.Source, &x.Status, &first, &last, &x.Seen); err != nil {
			return err
		}
		x.FirstSeen, x.LastSeen = time.UnixMilli(first).UTC(), time.UnixMilli(last).UTC()
		if err := fn(x); err != nil {
			return err
		}
	}
	return rows.Err()
}
