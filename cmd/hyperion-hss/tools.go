package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/backup"
	"lodestarnetworks.co.uk/hyperion/internal/config"
	"lodestarnetworks.co.uk/hyperion/internal/hss"
)

func fail(format string, a ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", a...)
	os.Exit(1)
}

func loadConfig(path string) *config.Config {
	cfg, err := config.Load(path)
	if err != nil {
		fail("configuration: %v", err)
	}
	return cfg
}

func quietLog() *slog.Logger {
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
}

// bundleKey resolves the key for a bundle: an explicit key file, else the
// configured backup key, else the master key of the configured HSS.
func bundleKey(cfg *config.Config, keyFile string, passphrase bool) backup.Key {
	if keyFile != "" {
		k, err := hss.BackupKeyFor(keyFile, passphrase, nil)
		if err != nil {
			fail("backup key: %v", err)
		}
		return k
	}
	if cfg.Backup.KeyFile != "" {
		k, err := hss.BackupKeyFor(cfg.Backup.KeyFile, cfg.Backup.Passphrase, nil)
		if err != nil {
			fail("backup key: %v", err)
		}
		return k
	}
	mk, err := cfg.MasterKeyBytes()
	if err != nil || mk == nil {
		// SQLite labs keep a generated key beside the database.
		st, key, err := hss.OpenStore(context.Background(), cfg, quietLog())
		if err != nil {
			fail("master key: %v", err)
		}
		st.Close()
		mk = key
	}
	k, err := hss.BackupKeyFor("", false, mk)
	if err != nil {
		fail("backup key: %v", err)
	}
	return k
}

func printSummary(sum *backup.Summary) {
	h := sum.Header
	fmt.Printf("bundle:      %s backup of site %s (%s %s)\n", h.Source, h.Site, h.Product, h.Version)
	fmt.Printf("created:     %s\n", h.CreatedAt.Format(time.RFC3339))
	fmt.Printf("encryption:  AES-256-GCM, key via %s\n", h.KDF)
	for _, k := range []string{"member", "subscriber", "secret", "sqn", "sim", "apn_profile", "ims_profile", "charging_rule",
		"roaming", "equipment", "eps_state", "ims_state", "user", "api_key", "meta", "audit"} {
		if n := sum.Counts[k]; n > 0 {
			fmt.Printf("  %-14s %d\n", k, n)
		}
	}
	fmt.Printf("key digest:  %s\n", sum.KeyDigest)
	for _, c := range sum.Conflicts {
		fmt.Printf("conflict:    %s\n", c)
	}
}

func runBackup(args []string) {
	fs := flag.NewFlagSet("backup", flag.ExitOnError)
	cfgPath := fs.String("config", os.Getenv("HSS_CONFIG"), "HSS configuration")
	out := fs.String("out", "", "bundle file to write (.hbk)")
	keyFile := fs.String("key-file", "", "dedicated backup key file (default: configured backup key or master key)")
	pass := fs.Bool("passphrase", false, "key-file holds a passphrase")
	noAudit := fs.Bool("no-audit", false, "leave the audit log out")
	_ = fs.Parse(args)
	if *out == "" {
		fail("backup: -out is required")
	}
	cfg := loadConfig(*cfgPath)
	key := bundleKey(cfg, *keyFile, *pass)
	ctx := context.Background()
	st, _, err := hss.OpenStore(ctx, cfg, quietLog())
	if err != nil {
		fail("database: %v", err)
	}
	defer st.Close()
	tmp := *out + ".partial"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		fail("backup: %v", err)
	}
	w, err := backup.NewWriter(f, key, backup.Header{Version: version, Site: cfg.Site.ID, Source: "hyperion"})
	if err == nil {
		err = backup.FromStore(ctx, st, w, !*noAudit)
	}
	var t *backup.Trailer
	if err == nil {
		t, err = w.Close()
	}
	if err == nil {
		err = f.Sync()
	}
	f.Close()
	if err != nil {
		os.Remove(tmp)
		fail("backup: %v", err)
	}
	if err := os.Rename(tmp, *out); err != nil {
		fail("backup: %v", err)
	}
	fmt.Printf("wrote %s\n", *out)
	printSummary(&backup.Summary{Header: backup.Header{Source: "hyperion", Site: cfg.Site.ID, Product: "Hyperion HSS", Version: version,
		CreatedAt: time.Now().UTC(), KDF: map[bool]string{true: "pbkdf2-sha256", false: "hkdf-sha256"}[key.Passphrase]},
		Counts: t.Counts, KeyDigest: t.KeyDigest})
}

func runVerify(args []string) {
	fs := flag.NewFlagSet("backup-verify", flag.ExitOnError)
	cfgPath := fs.String("config", os.Getenv("HSS_CONFIG"), "HSS configuration (for the master key)")
	in := fs.String("in", "", "bundle file")
	keyFile := fs.String("key-file", "", "backup key file")
	pass := fs.Bool("passphrase", false, "key-file holds a passphrase")
	asJSON := fs.Bool("json", false, "print the summary as JSON")
	_ = fs.Parse(args)
	f, err := os.Open(*in)
	if err != nil {
		fail("backup-verify: %v", err)
	}
	defer f.Close()
	var key backup.Key
	if *keyFile != "" {
		key, err = hss.BackupKeyFor(*keyFile, *pass, nil)
		if err != nil {
			fail("backup key: %v", err)
		}
	} else {
		key = bundleKey(loadConfig(*cfgPath), "", false)
	}
	r, err := backup.Open(f, key)
	if err != nil {
		fail("backup-verify: %v", err)
	}
	sum, err := backup.Restore(context.Background(), nil, r, backup.RestoreOptions{DryRun: true})
	if err != nil {
		fail("backup-verify: %v", err)
	}
	if *asJSON {
		_ = json.NewEncoder(os.Stdout).Encode(sum)
		return
	}
	fmt.Printf("%s verifies: every chunk authenticated, counts and key digest match the trailer\n", filepath.Base(*in))
	printSummary(sum)
}

func runRestore(args []string) {
	fs := flag.NewFlagSet("restore", flag.ExitOnError)
	cfgPath := fs.String("config", os.Getenv("HSS_CONFIG"), "HSS configuration (target database and master key)")
	in := fs.String("in", "", "bundle file")
	keyFile := fs.String("key-file", "", "backup key file (default: configured backup key or master key)")
	pass := fs.Bool("passphrase", false, "key-file holds a passphrase")
	replace := fs.Bool("replace", false, "wipe the target database first (stop the HSS before using this)")
	_ = fs.Parse(args)
	cfg := loadConfig(*cfgPath)
	key := bundleKey(cfg, *keyFile, *pass)
	f, err := os.Open(*in)
	if err != nil {
		fail("restore: %v", err)
	}
	defer f.Close()
	ctx := context.Background()
	st, _, err := hss.OpenStore(ctx, cfg, quietLog())
	if err != nil {
		fail("database: %v", err)
	}
	defer st.Close()
	if empty, _ := st.Empty(ctx); !empty && !*replace {
		fmt.Fprintln(os.Stderr, "note: the target database is not empty; the bundle will be merged into it")
	}
	// Validate the whole bundle before touching the database.
	r, err := backup.Open(f, key)
	if err != nil {
		fail("restore: %v", err)
	}
	if _, err := backup.Restore(ctx, nil, r, backup.RestoreOptions{DryRun: true}); err != nil {
		fail("restore: bundle failed verification: %v", err)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		fail("restore: %v", err)
	}
	r, _ = backup.Open(f, key)
	sum, err := backup.Restore(ctx, st, r, backup.RestoreOptions{Replace: *replace})
	if err != nil {
		fail("restore: %v", err)
	}
	digest, n, err := backup.StoreKeyDigest(ctx, st)
	if err != nil {
		fail("restore: reading back keys: %v", err)
	}
	printSummary(sum)
	if digest != sum.KeyDigest && *replace {
		fail("restore: key digest of the database (%d subscribers) does not match the bundle", n)
	}
	fmt.Printf("restored into %s database; key digest after restore: %s (%d subscribers)\n", st.Driver(), digest, n)
}

func runKeyDigest(args []string) {
	fs := flag.NewFlagSet("key-digest", flag.ExitOnError)
	cfgPath := fs.String("config", os.Getenv("HSS_CONFIG"), "HSS configuration")
	_ = fs.Parse(args)
	cfg := loadConfig(*cfgPath)
	st, _, err := hss.OpenStore(context.Background(), cfg, quietLog())
	if err != nil {
		fail("database: %v", err)
	}
	defer st.Close()
	d, n, err := backup.StoreKeyDigest(context.Background(), st)
	if err != nil {
		fail("key-digest: %v", err)
	}
	fmt.Printf("%s  %d subscribers\n", d, n)
}
