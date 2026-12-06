package main

import (
	"context"
	"database/sql"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/backup"
	"lodestarnetworks.co.uk/hyperion/internal/hss"
	"lodestarnetworks.co.uk/hyperion/internal/migrate"
	"lodestarnetworks.co.uk/hyperion/internal/model"
	"lodestarnetworks.co.uk/hyperion/internal/vcimport"
)

// migrationFlags are shared by the osmo-hlr and Open5GS importers.
type migrationFlags struct {
	out, keyFile, memberID, memberName, mcc, mnc, siteID *string
	pass, fiveG                                          *bool
}

func addMigrationFlags(fs *flag.FlagSet) migrationFlags {
	return migrationFlags{
		out:        fs.String("out", "", "bundle to write (.hbk)"),
		keyFile:    fs.String("key-file", "", "32-byte key (hex or base64) sealing the bundle; use the Hyperion master key file"),
		pass:       fs.Bool("passphrase", false, "key-file holds a passphrase"),
		memberID:   fs.String("member-id", "", "Hyperion member the subscribers join"),
		memberName: fs.String("member-name", "", "member display name"),
		mcc:        fs.String("mcc", "", "home MCC"),
		mnc:        fs.String("mnc", "", "home MNC"),
		siteID:     fs.String("site-id", "", "Hyperion site id (default: host name)"),
		fiveG:      fs.Bool("5g", false, "permit 5G for the member and its subscribers"),
	}
}

// writeBundle runs fill into a new bundle, verifies every chunk, and
// renames it into place only when verification passes.
func writeBundle(cmd, source string, f migrationFlags, imsis []string, fill func(context.Context, vcimport.Plan, *backup.Writer) (*vcimport.Report, error)) {
	if *f.out == "" || *f.keyFile == "" || *f.memberID == "" || *f.mcc == "" || *f.mnc == "" {
		fail("%s: -out, -key-file, -member-id, -mcc and -mnc are required", cmd)
	}
	if *f.memberName == "" {
		*f.memberName = *f.memberID
	}
	if *f.siteID == "" {
		h, _ := os.Hostname()
		*f.siteID = strings.ToLower(strings.Split(h, ".")[0])
	}
	plan, err := vcimport.BuildPlan(*f.memberID, *f.memberName, *f.mcc, *f.mnc, "", imsis, nil)
	if err != nil {
		fail("%s: %v", cmd, err)
	}
	plan.Services = model.Services{EPS: true, Legacy: true, IMS: true, SMS: true, Roaming: true, NonEPC: true, FiveG: *f.fiveG}
	plan.FiveG = *f.fiveG
	key, err := hss.BackupKeyFor(*f.keyFile, *f.pass, nil)
	if err != nil {
		fail("%s: key: %v", cmd, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	tmp := *f.out + ".partial"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		fail("%s: %v", cmd, err)
	}
	abort := func(format string, a ...any) {
		out.Close()
		os.Remove(tmp)
		fail(format, a...)
	}
	w, err := backup.NewWriter(out, key, backup.Header{Version: version, Site: *f.siteID, Source: source})
	if err != nil {
		abort("%s: %v", cmd, err)
	}
	rep, err := fill(ctx, plan, w)
	if err != nil {
		abort("%s: %v", cmd, err)
	}
	t, err := w.Close()
	if err == nil {
		err = out.Sync()
	}
	if err != nil {
		abort("%s: %v", cmd, err)
	}
	out.Close()
	rf, err := os.Open(tmp)
	if err != nil {
		fail("%s: %v", cmd, err)
	}
	r, err := backup.Open(rf, key)
	if err == nil {
		_, err = backup.Restore(ctx, nil, r, backup.RestoreOptions{DryRun: true})
	}
	rf.Close()
	if err != nil {
		os.Remove(tmp)
		fail("%s: written bundle failed verification: %v", cmd, err)
	}
	if err := os.Rename(tmp, *f.out); err != nil {
		fail("%s: %v", cmd, err)
	}
	fmt.Printf("wrote %s (verified)\n", *f.out)
	fmt.Printf("member:      %s (%s), PLMN %s-%s\n", plan.MemberID, plan.MemberName, plan.MCC, plan.MNC)
	var kinds []string
	for k := range t.Counts {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	for _, k := range kinds {
		fmt.Printf("  %-14s %d\n", k, t.Counts[k])
	}
	fmt.Printf("key digest:  %s\n", t.KeyDigest)
	for _, m := range rep.Warnings {
		fmt.Printf("warning:     %s\n", m)
	}
	fmt.Printf("restore with: hyperion-hss restore -config <hyperion.yaml> -in %s\n", *f.out)
}

// runImportOsmoHLR reads an osmo-hlr hlr.db (read-only) into a bundle.
func runImportOsmoHLR(args []string) {
	fs := flag.NewFlagSet("import-osmo-hlr", flag.ExitOnError)
	dbPath := fs.String("db", "", "osmo-hlr SQLite database (hlr.db)")
	apn := fs.String("apn", "internet", "APN for subscribers with packet access")
	indBits := fs.Uint("ind-bits", 5, "Hyperion auth.ind_bits, for sequence number conversion")
	f := addMigrationFlags(fs)
	_ = fs.Parse(args)
	if *dbPath == "" {
		fail("import-osmo-hlr: -db is required")
	}
	if _, err := os.Stat(*dbPath); err != nil {
		fail("import-osmo-hlr: %v", err)
	}
	db, err := sql.Open("sqlite", "file:"+*dbPath+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		fail("import-osmo-hlr: %v", err)
	}
	defer db.Close()
	var imsis []string
	if rows, err := db.Query("SELECT imsi FROM subscriber"); err == nil {
		for rows.Next() {
			var s sql.NullString
			if rows.Scan(&s) == nil && s.Valid {
				imsis = append(imsis, s.String)
			}
		}
		rows.Close()
	} else {
		fail("import-osmo-hlr: %s is not an osmo-hlr database: %v", *dbPath, err)
	}
	writeBundle("import-osmo-hlr", "osmo-hlr", f, imsis, func(ctx context.Context, plan vcimport.Plan, w *backup.Writer) (*vcimport.Report, error) {
		return migrate.OsmoHLR(ctx, db, plan, migrate.OsmoOptions{APN: *apn, IndBits: *indBits}, w)
	})
}

// runImportOpen5GS converts a mongoexport of the Open5GS subscribers
// collection into a bundle.
func runImportOpen5GS(args []string) {
	fs := flag.NewFlagSet("import-open5gs", flag.ExitOnError)
	in := fs.String("in", "", "mongoexport output: mongoexport --db open5gs --collection subscribers --jsonArray --out subscribers.json")
	f := addMigrationFlags(fs)
	_ = fs.Parse(args)
	if *in == "" {
		fail("import-open5gs: -in is required")
	}
	file, err := os.Open(*in)
	if err != nil {
		fail("import-open5gs: %v", err)
	}
	docs, err := migrate.ReadMongoExport(file)
	file.Close()
	if err != nil {
		fail("import-open5gs: %v", err)
	}
	var imsis []string
	for _, d := range docs {
		if s, ok := d["imsi"].(string); ok {
			imsis = append(imsis, s)
		}
	}
	writeBundle("import-open5gs", "open5gs", f, imsis, func(ctx context.Context, plan vcimport.Plan, w *backup.Writer) (*vcimport.Report, error) {
		return migrate.Open5GS(ctx, docs, plan, w)
	})
}
