package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"lodestarnetworks.co.uk/hyperion/internal/hss"
)

// runPlusIdentities rewrites number identities provisioned without the
// '+' (the PyHSS/VectorCore template spelling) into E.164 with it. It only
// reports unless -apply is given; applied changes are in the history and
// can be rolled back. Run it once no IMS core still expects the old
// spelling (a Kamailio registrar keyed by digits-only AoRs).
func runPlusIdentities(args []string) {
	fs := flag.NewFlagSet("plus-identities", flag.ExitOnError)
	cfgPath := fs.String("config", os.Getenv("HSS_CONFIG"), "HSS configuration (database and master key)")
	member := fs.String("member", "", "only this member (default: every member)")
	apply := fs.Bool("apply", false, "write the changes (default: report what would change)")
	_ = fs.Parse(args)
	cfg := loadConfig(*cfgPath)
	ctx := context.Background()
	st, _, err := hss.OpenStore(ctx, cfg, quietLog())
	if err != nil {
		fail("database: %v", err)
	}
	defer st.Close()
	rep, err := st.PlusIdentities(ctx, *member, *apply)
	if err != nil {
		fail("plus-identities: %v", err)
	}
	b, _ := json.MarshalIndent(rep, "", "  ")
	fmt.Println(string(b))
	if !*apply {
		fmt.Fprintln(os.Stderr, "nothing was written; run again with -apply to make these changes")
	}
}
