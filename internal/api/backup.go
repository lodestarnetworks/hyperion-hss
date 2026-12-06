package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/backup"
	"lodestarnetworks.co.uk/hyperion/internal/model"
	"lodestarnetworks.co.uk/hyperion/internal/store"
)

// BackupService is implemented by the HSS server.
type BackupService interface {
	BackupDir() string
	BackupNow(ctx context.Context) (string, *backup.Trailer, error)
	BackupKey() (backup.Key, error)
}

var reBackupName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,120}\.hbk$`)

func (s *Server) backupPath(name string) (string, bool) {
	if s.Backups == nil || s.Backups.BackupDir() == "" || !reBackupName.MatchString(name) {
		return "", false
	}
	return filepath.Join(s.Backups.BackupDir(), name), true
}

func (s *Server) listBackups(w http.ResponseWriter, r *http.Request, p *Principal) {
	type file struct {
		Name     string    `json:"name"`
		Size     int64     `json:"size"`
		Modified time.Time `json:"modified"`
	}
	out := map[string]any{"directory": "", "files": []file{}}
	if s.Backups != nil && s.Backups.BackupDir() != "" {
		out["directory"] = s.Backups.BackupDir()
		entries, _ := os.ReadDir(s.Backups.BackupDir())
		var files []file
		for _, e := range entries {
			if e.IsDir() || !reBackupName.MatchString(e.Name()) {
				continue
			}
			if info, err := e.Info(); err == nil {
				files = append(files, file{Name: e.Name(), Size: info.Size(), Modified: info.ModTime().UTC()})
			}
		}
		sort.Slice(files, func(i, j int) bool { return files[i].Name > files[j].Name })
		out["files"] = nz(files)
	}
	writeJSON(w, 200, out)
}

func (s *Server) createBackup(w http.ResponseWriter, r *http.Request, p *Principal) {
	if s.Backups == nil {
		writeErr(w, 503, "backups unavailable")
		return
	}
	name, t, err := s.Backups.BackupNow(r.Context())
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	s.c.Audit(r.Context(), p.Name, "", "backup", "backup", name, "")
	writeJSON(w, 200, map[string]any{"name": name, "counts": t.Counts, "key_digest": t.KeyDigest})
}

func (s *Server) downloadBackup(w http.ResponseWriter, r *http.Request, p *Principal) {
	path, ok := s.backupPath(r.PathValue("name"))
	if !ok {
		writeErr(w, 404, "not found")
		return
	}
	f, err := os.Open(path)
	if err != nil {
		writeErr(w, 404, "not found")
		return
	}
	defer f.Close()
	s.c.Audit(r.Context(), p.Name, "", "download", "backup", r.PathValue("name"), "")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+r.PathValue("name")+`"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.Copy(w, f)
}

func (s *Server) openBundle(r io.Reader) (*backup.Reader, error) {
	if s.Backups == nil {
		return nil, errors.New("backups unavailable")
	}
	key, err := s.Backups.BackupKey()
	if err != nil {
		return nil, err
	}
	return backup.Open(r, key)
}

func (s *Server) verifyBackup(w http.ResponseWriter, r *http.Request, p *Principal) {
	path, ok := s.backupPath(r.PathValue("name"))
	if !ok {
		writeErr(w, 404, "not found")
		return
	}
	f, err := os.Open(path)
	if err != nil {
		writeErr(w, 404, "not found")
		return
	}
	defer f.Close()
	br, err := s.openBundle(f)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	sum, err := backup.Restore(r.Context(), s.c.Store, br, backup.RestoreOptions{DryRun: true})
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	writeJSON(w, 200, sum)
}

// restoreBackup merges an uploaded bundle: documents are upserted, keys
// re-sealed with this HSS's master key, and SQNs only move forward. The
// upload is staged and verified end to end before anything is written.
func (s *Server) restoreBackup(w http.ResponseWriter, r *http.Request, p *Principal) {
	dir := os.TempDir()
	if s.Backups != nil && s.Backups.BackupDir() != "" {
		dir = s.Backups.BackupDir()
		_ = os.MkdirAll(dir, 0o700)
	}
	tmp, err := os.CreateTemp(dir, ".upload-*")
	if err != nil {
		s.fail(w, err)
		return
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if _, err := io.Copy(tmp, http.MaxBytesReader(w, r.Body, 8<<30)); err != nil {
		writeErr(w, 413, "upload failed: "+err.Error())
		return
	}
	pass := func(dry bool) (*backup.Summary, error) {
		if _, err := tmp.Seek(0, io.SeekStart); err != nil {
			return nil, err
		}
		br, err := s.openBundle(tmp)
		if err != nil {
			return nil, err
		}
		return backup.Restore(r.Context(), s.c.Store, br, backup.RestoreOptions{DryRun: dry})
	}
	sum, err := pass(true)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	if r.URL.Query().Get("dry_run") == "true" {
		writeJSON(w, 200, sum)
		return
	}
	if sum, err = pass(false); err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	s.c.Policy.Invalidate()
	s.c.InvalidateEIR()
	s.c.Audit(r.Context(), p.Name, "", "restore", "backup", sum.Header.Site,
		fmt.Sprintf("%d subscribers from %s backup of %s", sum.Counts["subscriber"], sum.Header.Source, sum.Header.CreatedAt.Format(time.RFC3339)))
	writeJSON(w, 200, sum)
}

func (s *Server) keyDigest(w http.ResponseWriter, r *http.Request, p *Principal) {
	d, n, err := backup.StoreKeyDigest(r.Context(), s.c.Store)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"key_digest": d, "subscribers": n})
}

// --- operation history ------------------------------------------------------------------

func redactHistory(e *store.HistoryEntry) {
	scrub := func(b json.RawMessage, fields ...string) json.RawMessage {
		if b == nil {
			return nil
		}
		var m map[string]any
		if json.Unmarshal(b, &m) != nil {
			return nil
		}
		for _, f := range fields {
			if _, ok := m[f]; ok {
				m[f] = "redacted"
			}
		}
		out, _ := json.Marshal(m)
		return out
	}
	switch e.Kind {
	case model.KindSecret:
		e.Before, e.After = scrub(e.Before, "sealed"), scrub(e.After, "sealed")
	case model.KindUser:
		e.Before, e.After = scrub(e.Before, "password_hash"), scrub(e.After, "password_hash")
	case model.KindAPIKey:
		e.Before, e.After = scrub(e.Before, "hash"), scrub(e.After, "hash")
	}
}

func (s *Server) history(w http.ResponseWriter, r *http.Request, p *Principal) {
	q := r.URL.Query()
	f := store.HistoryFilter{Kind: q.Get("kind"), ID: q.Get("id")}
	f.Limit, _ = strconv.Atoi(q.Get("limit"))
	f.Before, _ = strconv.ParseInt(q.Get("before"), 10, 64)
	if p.Member != "" {
		f.Members = []string{p.Member}
	}
	items, err := s.c.Store.History(r.Context(), f)
	if err != nil {
		s.fail(w, err)
		return
	}
	for _, e := range items {
		redactHistory(e)
	}
	writeJSON(w, 200, map[string]any{"items": nz(items)})
}

// revert restores the document to its state before a history entry. It is
// refused when the document has changed since, unless force=true.
func (s *Server) revert(w http.ResponseWriter, r *http.Request, p *Principal) {
	seq, _ := strconv.ParseInt(r.PathValue("seq"), 10, 64)
	e, err := s.c.Store.HistoryEntryBySeq(r.Context(), seq)
	if err != nil || !p.Allows(e.MemberID) || e.MemberID == "" && !p.FederationAdmin() {
		writeErr(w, 404, "not found")
		return
	}
	ctx := r.Context()
	cur, exists, err := s.c.Store.CurrentBody(ctx, e.Kind, e.ID)
	if err != nil {
		s.fail(w, err)
		return
	}
	if r.URL.Query().Get("force") != "true" {
		if e.Op == "delete" && exists || e.Op != "delete" && (!exists || !store.SameContent(cur, e.After)) {
			writeErr(w, 409, "changed since this entry", "the document has changed since; revert the newer entries first or force the revert")
			return
		}
	}
	var oldSub, newSub *model.Subscriber
	if e.Kind == model.KindSubscriber && exists {
		oldSub = &model.Subscriber{}
		_ = json.Unmarshal(cur, oldSub)
	}
	if e.Before == nil {
		if !exists {
			writeJSON(w, 200, map[string]string{"status": "nothing to revert"})
			return
		}
		d := store.NewDoc(e.Kind)
		if err := json.Unmarshal(cur, d); err != nil {
			s.fail(w, err)
			return
		}
		if oldSub != nil {
			gone := *oldSub
			gone.Status = "suspended"
			s.propagate(oldSub, &gone)
		}
		if err := s.c.Store.Delete(ctx, d); err != nil {
			s.fail(w, err)
			return
		}
	} else {
		d := store.NewDoc(e.Kind)
		if d == nil || json.Unmarshal(e.Before, d) != nil {
			writeErr(w, 422, "cannot restore this entry")
			return
		}
		if err := s.c.Store.Put(ctx, d); err != nil {
			s.fail(w, err)
			return
		}
		if sub, ok := d.(*model.Subscriber); ok {
			newSub = sub
			if oldSub == nil {
				oldSub = &model.Subscriber{IMSI: sub.IMSI, MemberID: sub.MemberID}
			}
			s.propagate(oldSub, newSub)
		}
	}
	switch e.Kind {
	case model.KindMember, model.KindRoaming:
		s.c.Policy.Invalidate()
	case model.KindEquipment:
		s.c.InvalidateEIR()
	}
	s.c.Audit(ctx, p.Name, e.MemberID, "revert", e.Kind, e.ID, "history #"+strconv.FormatInt(seq, 10))
	writeJSON(w, 200, map[string]string{"status": "reverted"})
}
