package main

import (
	"context"
	"database/sql"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/backup"
	"lodestarnetworks.co.uk/hyperion/internal/hss"
	"lodestarnetworks.co.uk/hyperion/internal/vcimport"
)

// runImportVectorCore reads a VectorCore database (read-only) and writes an
// encrypted Hyperion bundle plus, optionally, a matching configuration.
func runImportVectorCore(args []string) {
	fs := flag.NewFlagSet("import-vectorcore", flag.ExitOnError)
	vcCfg := fs.String("vectorcore-config", "", "VectorCore hss.yaml (database credentials, identity, listeners)")
	dsn := fs.String("dsn", "", "PostgreSQL DSN of the VectorCore database (default: from -vectorcore-config)")
	out := fs.String("out", "", "bundle to write (.hbk)")
	keyFile := fs.String("key-file", "", "32-byte key (hex or base64) sealing the bundle; use the Hyperion master key file")
	pass := fs.Bool("passphrase", false, "key-file holds a passphrase")
	memberID := fs.String("member-id", "lodestar", "Hyperion member the subscribers join")
	memberName := fs.String("member-name", "Lodestar Networks", "member display name")
	mcc := fs.String("mcc", "", "home MCC (default: VectorCore hss.MCC)")
	mnc := fs.String("mnc", "", "home MNC (default: VectorCore hss.MNC)")
	siteID := fs.String("site-id", "", "Hyperion site id (default: host name)")
	cfgOut := fs.String("config-out", "", "also write a Hyperion configuration derived from the VectorCore one")
	dbPath := fs.String("db", "/var/lib/hyperion-hss/hyperion.db", "database path for the generated configuration")
	backupDir := fs.String("backup-dir", "/var/backups/hyperion-hss", "backup directory for the generated configuration")
	masterKeyFile := fs.String("master-key-file", "/etc/hyperion-hss/master.key", "master key path for the generated configuration")
	_ = fs.Parse(args)
	if *out == "" || *keyFile == "" {
		fail("import-vectorcore: -out and -key-file are required")
	}
	if *siteID == "" {
		h, _ := os.Hostname()
		*siteID = strings.ToLower(strings.Split(h, ".")[0])
	}
	var vc *vcimport.VCConfig
	if *vcCfg != "" {
		var err error
		if vc, err = vcimport.LoadConfig(*vcCfg); err != nil {
			fail("import-vectorcore: %v", err)
		}
		if *dsn == "" {
			if *dsn, err = vc.DSN(); err != nil {
				fail("import-vectorcore: %v", err)
			}
		}
	}
	if *dsn == "" {
		fail("import-vectorcore: pass -vectorcore-config or -dsn")
	}
	key, err := hss.BackupKeyFor(*keyFile, *pass, nil)
	if err != nil {
		fail("import-vectorcore: key: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	driver := "pgx"
	if strings.HasPrefix(*dsn, "file:") || strings.HasSuffix(*dsn, ".db") {
		driver = "sqlite"
	}
	db, err := sql.Open(driver, *dsn)
	if err != nil {
		fail("import-vectorcore: %v", err)
	}
	defer db.Close()
	if err := db.PingContext(ctx); err != nil {
		fail("import-vectorcore: cannot reach the VectorCore database: %v", err)
	}
	var imsis []string
	if rows, err := db.QueryContext(ctx, "SELECT imsi FROM subscriber"); err == nil {
		for rows.Next() {
			var s sql.NullString
			if rows.Scan(&s) == nil && s.Valid {
				imsis = append(imsis, s.String)
			}
		}
		rows.Close()
	}
	var plan vcimport.Plan
	switch {
	case *mcc != "" && *mnc != "":
		plan, err = vcimport.BuildPlan(*memberID, *memberName, *mcc, *mnc, "", imsis, vc)
	case vc != nil:
		plan, err = vc.Plan(*memberID, *memberName, imsis)
	default:
		err = fmt.Errorf("pass -mcc and -mnc, or -vectorcore-config")
	}
	if err != nil {
		fail("import-vectorcore: %v", err)
	}

	tmp := *out + ".partial"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		fail("import-vectorcore: %v", err)
	}
	abort := func(format string, a ...any) {
		f.Close()
		os.Remove(tmp)
		fail(format, a...)
	}
	w, err := backup.NewWriter(f, key, backup.Header{Version: version, Site: *siteID, Source: "vectorcore"})
	if err != nil {
		abort("import-vectorcore: %v", err)
	}
	rep, err := vcimport.Import(ctx, db, driver == "pgx", plan, w)
	if err != nil {
		abort("import-vectorcore: %v", err)
	}
	t, err := w.Close()
	if err == nil {
		err = f.Sync()
	}
	if err != nil {
		abort("import-vectorcore: %v", err)
	}
	f.Close()
	rep.BundleDigest = t.KeyDigest
	if rep.SourceDigest != "" && rep.SourceDigest != rep.BundleDigest {
		os.Remove(tmp)
		fail("import-vectorcore: key digest mismatch: PostgreSQL computed %s, the bundle holds %s", rep.SourceDigest, rep.BundleDigest)
	}
	// Re-open and verify every chunk before declaring success.
	rf, err := os.Open(tmp)
	if err != nil {
		fail("import-vectorcore: %v", err)
	}
	r, err := backup.Open(rf, key)
	if err == nil {
		_, err = backup.Restore(ctx, nil, r, backup.RestoreOptions{DryRun: true})
	}
	rf.Close()
	if err != nil {
		os.Remove(tmp)
		fail("import-vectorcore: written bundle failed verification: %v", err)
	}
	if err := os.Rename(tmp, *out); err != nil {
		fail("import-vectorcore: %v", err)
	}
	fmt.Printf("wrote %s (verified)\n", *out)
	fmt.Printf("member:      %s (%s), PLMN %s-%s, IMS domain %s\n", plan.MemberID, plan.MemberName, plan.MCC, plan.MNC, plan.IMSDomain)
	for _, k := range []string{"subscriber", "secret", "sqn", "sim", "apn_profile", "charging_rule", "ims_profile", "ims_state", "eps_state",
		"equipment", "imei", "tac", "member", "audit"} {
		if n := t.Counts[k]; n > 0 {
			fmt.Printf("  %-14s %d\n", k, n)
		}
	}
	fmt.Printf("key digest:  %s (bundle)\n", rep.BundleDigest)
	if rep.SourceDigest != "" {
		fmt.Printf("             %s (computed by VectorCore's PostgreSQL) match\n", rep.SourceDigest)
	}
	for _, wmsg := range rep.Warnings {
		fmt.Printf("warning:     %s\n", wmsg)
	}
	if *cfgOut != "" {
		if vc == nil {
			fail("import-vectorcore: -config-out needs -vectorcore-config")
		}
		hc := vc.HyperionConfig(plan, *siteID, *masterKeyFile, *dbPath, *backupDir)
		b, err := vcimport.RenderConfig(hc, fmt.Sprintf(`Hyperion HSS configuration generated from VectorCore on %s.
Keeps VectorCore's Diameter identity, listeners, GSUP, PCRF and UDM settings.
Review peers, the HTTP listener and 5g.udm.api_root before the cutover.`, time.Now().UTC().Format(time.RFC3339)))
		if err != nil {
			fail("import-vectorcore: %v", err)
		}
		if err := os.WriteFile(*cfgOut, b, 0o640); err != nil {
			fail("import-vectorcore: %v", err)
		}
		fmt.Printf("wrote %s\n", *cfgOut)
	}
}
