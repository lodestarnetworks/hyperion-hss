package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/model"
)

// InsertEvents appends events to the activity log in one transaction.
func (s *Store) InsertEvents(ctx context.Context, evs []model.Event) error {
	if len(evs) == 0 {
		return nil
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		stmt, err := tx.PrepareContext(ctx, s.q(`INSERT INTO events (ts, type, imsi, member_id, iface, node, result, site, data)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`))
		if err != nil {
			return err
		}
		defer stmt.Close()
		for _, e := range evs {
			var data any
			if len(e.Data) > 0 {
				b, _ := json.Marshal(e.Data)
				data = string(b)
			}
			if _, err := stmt.ExecContext(ctx, e.Time.UnixNano(), e.Type, e.IMSI, e.MemberID, e.Interface, e.Node, e.Result, e.Site, data); err != nil {
				return err
			}
		}
		return nil
	})
}

// EventFilter narrows activity log queries.
type EventFilter struct {
	IMSI    string
	Member  string
	Members []string
	Type    string // exact type, or a prefix ending in "."
	Before  int64  // seq
	Limit   int
}

// Events returns the newest matching events first.
func (s *Store) Events(ctx context.Context, f EventFilter) ([]model.Event, error) {
	w, args := []string{"1=1"}, []any{}
	if f.IMSI != "" {
		w, args = append(w, "imsi=?"), append(args, f.IMSI)
	}
	if f.Member != "" {
		w, args = append(w, "member_id=?"), append(args, f.Member)
	}
	if len(f.Members) > 0 {
		w = append(w, "member_id IN ("+strings.TrimSuffix(strings.Repeat("?,", len(f.Members)), ",")+")")
		for _, m := range f.Members {
			args = append(args, m)
		}
	}
	if strings.HasSuffix(f.Type, ".") {
		w, args = append(w, "type LIKE ?"), append(args, f.Type+"%")
	} else if f.Type != "" {
		w, args = append(w, "type=?"), append(args, f.Type)
	}
	if f.Before > 0 {
		w, args = append(w, "seq<?"), append(args, f.Before)
	}
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 100
	}
	rows, err := s.db.QueryContext(ctx, s.q("SELECT seq, ts, type, imsi, member_id, iface, node, result, site, data FROM events WHERE "+
		strings.Join(w, " AND ")+" ORDER BY seq DESC LIMIT ?"), append(args, f.Limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.Event{}
	for rows.Next() {
		var e model.Event
		var ts int64
		var data sql.NullString
		if err := rows.Scan(&e.Seq, &ts, &e.Type, &e.IMSI, &e.MemberID, &e.Interface, &e.Node, &e.Result, &e.Site, &data); err != nil {
			return nil, err
		}
		e.Time = time.Unix(0, ts).UTC()
		if data.Valid && data.String != "" {
			_ = json.Unmarshal([]byte(data.String), &e.Data)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// PruneEvents drops events older than cutoff.
func (s *Store) PruneEvents(ctx context.Context, cutoff time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, s.q("DELETE FROM events WHERE ts < ?"), cutoff.UnixNano())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
