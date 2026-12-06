package backup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"lodestarnetworks.co.uk/hyperion/internal/model"
	"lodestarnetworks.co.uk/hyperion/internal/store"
)

// skipKinds are runtime sessions that are not worth carrying to a new HSS.
var skipKinds = map[string]bool{model.KindPolicySession: true, model.KindRxSession: true}

// FromStore writes a complete store into a bundle.
func FromStore(ctx context.Context, st *store.Store, w *Writer, withAudit bool) error {
	err := st.ExportDocs(ctx, func(kind, id string, body json.RawMessage) error {
		if skipKinds[kind] {
			return nil
		}
		if kind == model.KindSecret {
			var d model.SecretDoc
			if err := json.Unmarshal(body, &d); err != nil {
				return err
			}
			sec, err := st.Unseal(&d)
			if err != nil {
				return fmt.Errorf("open keys of %s: %w", id, err)
			}
			return w.Secret(d.MemberID, sec)
		}
		return w.Doc(kind, id, body)
	})
	if err != nil {
		return err
	}
	if err := st.ExportSQNs(ctx, w.SQN); err != nil {
		return err
	}
	if err := st.ExportMeta(ctx, w.Meta); err != nil {
		return err
	}
	if err := st.ExportTACs(ctx, w.Device); err != nil {
		return err
	}
	if err := st.ExportIMEIHistory(ctx, w.Sighting); err != nil {
		return err
	}
	if withAudit {
		return st.ExportAudit(ctx, w.Audit)
	}
	return nil
}

// StoreKeyDigest computes the key digest of a live store.
func StoreKeyDigest(ctx context.Context, st *store.Store) (string, int, error) {
	var d KeyDigest
	err := st.ExportDocs(ctx, func(kind, id string, body json.RawMessage) error {
		if kind != model.KindSecret {
			return nil
		}
		var doc model.SecretDoc
		if err := json.Unmarshal(body, &doc); err != nil {
			return err
		}
		sec, err := st.Unseal(&doc)
		if err != nil {
			return fmt.Errorf("open keys of %s: %w", id, err)
		}
		d.Add(sec.IMSI, sec.K, sec.OP)
		return nil
	})
	return d.Sum(), d.Len(), err
}

// RestoreOptions control a restore.
type RestoreOptions struct {
	// Replace wipes the store first (offline full restore). Otherwise the
	// bundle is merged: documents are upserted and sequence numbers only
	// ever move forward.
	Replace bool
	// Audit also imports the audit log (always on with Replace).
	Audit bool
	// DryRun decrypts and validates everything without writing.
	DryRun bool
}

// Summary reports what a restore or verification found.
type Summary struct {
	Header    Header         `json:"header"`
	Counts    map[string]int `json:"counts"`
	KeyDigest string         `json:"key_digest"`
	Conflicts []string       `json:"conflicts,omitempty"`
}

// Restore applies a bundle to a store.
func Restore(ctx context.Context, st *store.Store, r *Reader, o RestoreOptions) (*Summary, error) {
	ctx = store.WithActor(ctx, "restore")
	if st == nil {
		o.DryRun = true
	}
	if o.Replace && !o.DryRun {
		if err := st.Wipe(ctx); err != nil {
			return nil, err
		}
	}
	sum := &Summary{Header: r.Header()}
	var tacs []store.TAC
	flush := func() error {
		if len(tacs) == 0 || o.DryRun {
			tacs = tacs[:0]
			return nil
		}
		_, err := st.PutTACs(ctx, tacs)
		tacs = tacs[:0]
		return err
	}
	for {
		rec, err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if o.DryRun {
			continue
		}
		switch rec.T {
		case "doc":
			d := store.NewDoc(rec.Kind)
			if d == nil {
				sum.Conflicts = append(sum.Conflicts, "unknown kind "+rec.Kind+" "+rec.ID)
				continue
			}
			if err := json.Unmarshal(rec.Body, d); err != nil {
				return nil, fmt.Errorf("%s %s: %w", rec.Kind, rec.ID, err)
			}
			if err := st.Put(ctx, d); err != nil {
				var ce *store.ConflictError
				if errors.As(err, &ce) {
					sum.Conflicts = append(sum.Conflicts, fmt.Sprintf("%s %s: %v", rec.Kind, rec.ID, err))
					continue
				}
				return nil, fmt.Errorf("%s %s: %w", rec.Kind, rec.ID, err)
			}
		case "secret":
			if err := st.PutSecrets(ctx, rec.Member, rec.Secret); err != nil {
				return nil, fmt.Errorf("keys of %s: %w", rec.ID, err)
			}
		case "sqn":
			if err := st.MergeSQN(ctx, rec.ID, rec.SQN); err != nil {
				return nil, err
			}
		case "meta":
			if err := st.SetMeta(ctx, rec.K, rec.V); err != nil {
				return nil, err
			}
		case "audit":
			if (o.Replace || o.Audit) && rec.Audit != nil {
				if err := st.ImportAudit(ctx, *rec.Audit); err != nil {
					return nil, err
				}
			}
		case "tac":
			if rec.Device != nil {
				if tacs = append(tacs, *rec.Device); len(tacs) >= 5000 {
					if err := flush(); err != nil {
						return nil, err
					}
				}
			}
		case "imei":
			if rec.Sighting != nil {
				if err := st.SeenIMEI(ctx, *rec.Sighting); err != nil {
					return nil, err
				}
			}
		}
	}
	if err := flush(); err != nil {
		return nil, err
	}
	t := r.Trailer()
	sum.Counts, sum.KeyDigest = t.Counts, t.KeyDigest
	return sum, nil
}
