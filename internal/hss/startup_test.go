package hss

import (
	"context"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/config"
)

// The service manager must not report a working installation if a configured
// HTTP endpoint cannot start.
func TestStartupRejectsBrokenHTTPEndpoints(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	for _, test := range []struct {
		label, want string
		http        config.HTTP
	}{
		{"bad console certificate", "http TLS credentials", config.HTTP{Listen: "127.0.0.1:0", TLS: &config.TLSFiles{Cert: filepath.Join(t.TempDir(), "missing.crt")}}},
		{"occupied metrics port", "metrics listen", config.HTTP{Listen: "127.0.0.1:0", MetricsListen: occupied.Addr().String()}},
	} {
		t.Run(test.label, func(t *testing.T) {
			cfg := config.Default()
			cfg.Diameter.Listen = []config.Listener{{Transport: "tcp", Address: "127.0.0.1:0"}}
			cfg.Database.DSN = filepath.Join(t.TempDir(), "hss.db")
			cfg.HTTP = test.http
			s, err := New(context.Background(), cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), "test")
			if err != nil {
				t.Fatal(err)
			}
			err = s.Start(context.Background())
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			s.Shutdown(ctx)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("expected %q startup error, got %v", test.want, err)
			}
		})
	}
}
