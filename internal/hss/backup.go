package hss

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/backup"
	"lodestarnetworks.co.uk/hyperion/internal/config"
	"lodestarnetworks.co.uk/hyperion/internal/secret"
	"lodestarnetworks.co.uk/hyperion/internal/store"
)

// BackupKey returns the key that seals and opens bundles.
func (s *Server) BackupKey() (backup.Key, error) {
	return BackupKeyFor(s.Cfg.Backup.KeyFile, s.Cfg.Backup.Passphrase, s.masterKey)
}

// BackupKeyFor resolves a backup key file, falling back to the master key.
func BackupKeyFor(file string, passphrase bool, master []byte) (backup.Key, error) {
	if file == "" {
		if len(master) != 32 {
			return backup.Key{}, fmt.Errorf("no backup key: set backup.key_file or a master key")
		}
		return backup.Key{Material: master}, nil
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return backup.Key{}, err
	}
	v := strings.TrimSpace(string(b))
	if passphrase {
		return backup.Key{Material: []byte(v), Passphrase: true}, nil
	}
	if k, err := hex.DecodeString(v); err == nil && len(k) == 32 {
		return backup.Key{Material: k}, nil
	}
	if k, err := base64.StdEncoding.DecodeString(v); err == nil && len(k) == 32 {
		return backup.Key{Material: k}, nil
	}
	return backup.Key{}, fmt.Errorf("%s must hold 32 bytes as hex or base64 (or set backup.passphrase)", file)
}

// WriteBackup streams a complete bundle of this HSS to w.
func (s *Server) WriteBackup(ctx context.Context, w io.Writer) (*backup.Trailer, error) {
	key, err := s.BackupKey()
	if err != nil {
		return nil, err
	}
	bw, err := backup.NewWriter(w, key, backup.Header{Version: s.Core.Version, Site: s.Cfg.Site.ID, Source: "hyperion"})
	if err != nil {
		return nil, err
	}
	if err := backup.FromStore(ctx, s.Core.Store, bw, true); err != nil {
		return nil, err
	}
	return bw.Close()
}

// BackupDir is where scheduled and on-demand backups are written.
func (s *Server) BackupDir() string { return s.Cfg.Backup.Directory }

// BackupNow writes a bundle into the backup directory, keeping the newest
// backup.keep files.
func (s *Server) BackupNow(ctx context.Context) (string, *backup.Trailer, error) {
	dir := s.Cfg.Backup.Directory
	if dir == "" {
		return "", nil, fmt.Errorf("backup.directory is not configured")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", nil, err
	}
	name := fmt.Sprintf("hyperion-%s-%s.hbk", s.Cfg.Site.ID, time.Now().UTC().Format("20060102T150405Z"))
	tmp, err := os.CreateTemp(dir, ".partial-*")
	if err != nil {
		return "", nil, err
	}
	defer os.Remove(tmp.Name())
	t, err := s.WriteBackup(ctx, tmp)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", nil, err
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, name)); err != nil {
		return "", nil, err
	}
	s.pruneBackups(dir)
	s.Core.Audit(ctx, "system", "", "backup", "backup", name, fmt.Sprintf("%d subscribers", t.Counts["subscriber"]))
	return name, t, nil
}

func (s *Server) pruneBackups(dir string) {
	keep := s.Cfg.Backup.Keep
	if keep <= 0 {
		return
	}
	files, _ := filepath.Glob(filepath.Join(dir, "hyperion-*.hbk"))
	sort.Strings(files) // names carry a UTC timestamp
	for len(files) > keep {
		_ = os.Remove(files[0])
		files = files[1:]
	}
}

// maintenance runs scheduled backups and prunes the operation history.
func (s *Server) maintenance(ctx context.Context) {
	var backups <-chan time.Time
	if s.Cfg.Backup.Directory != "" && s.Cfg.Backup.Interval.Duration > 0 {
		t := time.NewTicker(s.Cfg.Backup.Interval.Duration)
		defer t.Stop()
		backups = t.C
	}
	prune := time.NewTicker(time.Hour)
	defer prune.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-backups:
			if name, _, err := s.BackupNow(ctx); err != nil {
				s.Log.Error("scheduled backup failed", "err", err)
			} else {
				s.Log.Info("scheduled backup written", "file", name)
			}
		case <-prune.C:
			if r := s.Cfg.Backup.HistoryRetention.Duration; r > 0 {
				if n, err := s.Core.Store.PruneHistory(ctx, time.Now().Add(-r)); err == nil && n > 0 {
					s.Log.Info("pruned operation history", "entries", n)
				}
			}
		}
	}
}

// OpenStore opens the configured database with its sealing key, for
// offline tools (backup, restore, import) that do not start the HSS.
func OpenStore(ctx context.Context, cfg *config.Config, log *slog.Logger) (*store.Store, []byte, error) {
	key, err := masterKey(cfg, log)
	if err != nil {
		return nil, nil, err
	}
	sealer, err := secret.NewSealer(key)
	if err != nil {
		return nil, nil, err
	}
	st, err := store.Open(ctx, store.Options{Driver: cfg.Database.Driver, DSN: cfg.Database.DSN, Site: cfg.Site.ID,
		Sealer: sealer, Journal: cfg.Replication.Enabled})
	return st, key, err
}
