// Command hyperion-hss runs Hyperion HSS, the Lodestar Networks Home
// Subscriber Server, and its backup, restore and migration tools.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/config"
	"lodestarnetworks.co.uk/hyperion/internal/hss"
)

// version is set at build time with -ldflags "-X main.version=…".
var version = "1.2.2"

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version":
			fmt.Println(version)
			return
		case "backup":
			runBackup(os.Args[2:])
			return
		case "backup-verify":
			runVerify(os.Args[2:])
			return
		case "restore":
			runRestore(os.Args[2:])
			return
		case "key-digest":
			runKeyDigest(os.Args[2:])
			return
		case "import-vectorcore", "import-pyhss":
			runImportVectorCore(os.Args[2:])
			return
		case "import-osmo-hlr":
			runImportOsmoHLR(os.Args[2:])
			return
		case "import-open5gs":
			runImportOpen5GS(os.Args[2:])
			return
		case "plus-identities":
			runPlusIdentities(os.Args[2:])
			return
		case "keygen":
			k := make([]byte, 32)
			if _, err := rand.Read(k); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			fmt.Println(hex.EncodeToString(k))
			return
		}
	}
	cfgPath := flag.String("config", os.Getenv("HSS_CONFIG"), "path to the YAML configuration file")
	demo := flag.Bool("seed-demo", os.Getenv("HSS_SEED_DEMO") == "true", "load a demo federation into an empty database")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, `Hyperion HSS %s

Usage:
  hyperion-hss [-config file.yaml] [-seed-demo]      run the HSS
  hyperion-hss backup -config file.yaml -out x.hbk   write an encrypted backup bundle
  hyperion-hss backup-verify -in x.hbk               check a bundle without restoring it
  hyperion-hss restore -config file.yaml -in x.hbk [-replace]
  hyperion-hss key-digest -config file.yaml          digest of every Ki/OPc, to compare systems
  hyperion-hss import-vectorcore -vectorcore-config hss.yaml -key-file master.key -out x.hbk [-config-out hyperion.yaml]
  hyperion-hss keygen                                print a new 256-bit key
  hyperion-hss version

`, version)
		flag.PrintDefaults()
	}
	flag.Parse()

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "configuration:", err)
		os.Exit(2)
	}
	log := newLogger(cfg.Log)
	slog.SetDefault(log)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	srv, err := hss.New(ctx, cfg, log, version)
	if err != nil {
		log.Error("startup failed", "err", err)
		os.Exit(1)
	}
	if *demo {
		if err := srv.SeedDemo(ctx); err != nil {
			log.Error("demo seed failed", "err", err)
			os.Exit(1)
		}
	}
	if err := srv.Start(ctx); err != nil {
		log.Error("startup failed", "err", err)
		os.Exit(1)
	}
	if err := notifyReady(os.Getenv("NOTIFY_SOCKET")); err != nil {
		log.Error("cannot signal readiness to the service manager", "err", err)
		os.Exit(1)
	}
	<-ctx.Done()
	sctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	srv.Shutdown(sctx)
	log.Info("stopped")
}

// A foreground HSS has no notify socket. A Type=notify service reaches
// active only after the database and configured listeners are ready.
func notifyReady(socket string) error {
	if socket == "" {
		return nil
	}
	conn, err := net.Dial("unixgram", socket)
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write([]byte("READY=1"))
	return err
}

func newLogger(c config.Log) *slog.Logger {
	lvl := slog.LevelInfo
	switch strings.ToLower(c.Level) {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	}
	opts := &slog.HandlerOptions{Level: lvl}
	if c.Format == "text" {
		return slog.New(slog.NewTextHandler(os.Stdout, opts))
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, opts))
}
