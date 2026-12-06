// Package hss wires the HSS together: storage, policy, Diameter
// applications, replication, the HTTP API and observability.
package hss

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/api"
	"lodestarnetworks.co.uk/hyperion/internal/config"
	"lodestarnetworks.co.uk/hyperion/internal/core"
	"lodestarnetworks.co.uk/hyperion/internal/cx"
	"lodestarnetworks.co.uk/hyperion/internal/diameter"
	"lodestarnetworks.co.uk/hyperion/internal/events"
	"lodestarnetworks.co.uk/hyperion/internal/federation"
	"lodestarnetworks.co.uk/hyperion/internal/gsup"
	"lodestarnetworks.co.uk/hyperion/internal/metrics"
	"lodestarnetworks.co.uk/hyperion/internal/model"
	"lodestarnetworks.co.uk/hyperion/internal/pcrf"
	"lodestarnetworks.co.uk/hyperion/internal/replication"
	"lodestarnetworks.co.uk/hyperion/internal/s6a"
	"lodestarnetworks.co.uk/hyperion/internal/s6c"
	"lodestarnetworks.co.uk/hyperion/internal/secret"
	"lodestarnetworks.co.uk/hyperion/internal/sh"
	"lodestarnetworks.co.uk/hyperion/internal/store"
	"lodestarnetworks.co.uk/hyperion/internal/swx"
	"lodestarnetworks.co.uk/hyperion/internal/trace"
	"lodestarnetworks.co.uk/hyperion/internal/udm"
	"lodestarnetworks.co.uk/hyperion/internal/web"
	"lodestarnetworks.co.uk/hyperion/internal/zh"
)

// Server is a running HSS instance.
type Server struct {
	Cfg  *config.Config
	Core *core.Core
	API  *api.Server
	Repl *replication.Replicator
	GSUP *gsup.Server
	PCRF *pcrf.PCRF
	UDM  *udm.Server
	Bus  *events.Bus
	Log  *slog.Logger

	DiameterAddrs []net.Addr
	HTTPAddr      net.Addr
	GSUPAddr      net.Addr
	UDMAddr       net.Addr

	httpSrv, metricsSrv *http.Server
	listening           atomic.Bool
	cancel              context.CancelFunc
	masterKey           []byte
	shutdownOnce        sync.Once
}

// New builds an HSS from configuration without opening network listeners.
func New(ctx context.Context, cfg *config.Config, log *slog.Logger, version string) (*Server, error) {
	key, err := masterKey(cfg, log)
	if err != nil {
		return nil, err
	}
	sealer, err := secret.NewSealer(key)
	if err != nil {
		return nil, err
	}
	st, err := store.Open(ctx, store.Options{Driver: cfg.Database.Driver, DSN: cfg.Database.DSN, Site: cfg.Site.ID,
		Sealer: sealer, Journal: cfg.Replication.Enabled})
	if err != nil {
		return nil, err
	}
	m := metrics.New(version, cfg.Site.ID)
	tr := trace.New(4000)
	pol := federation.New(st, cfg.Federation)
	var hostIPs []net.IP
	for _, s := range cfg.Diameter.HostIPs {
		if ip := net.ParseIP(s); ip != nil {
			hostIPs = append(hostIPs, ip)
		}
	}
	peers := make([]diameter.PeerConfig, 0, len(cfg.Diameter.Peers))
	for _, p := range cfg.Diameter.Peers {
		pc := p.PeerConfig
		if p.TLSFiles != nil {
			if pc.TLS, err = clientTLS(p.TLSFiles); err != nil {
				return nil, fmt.Errorf("peer %s TLS: %w", p.Host, err)
			}
		}
		peers = append(peers, pc)
	}
	node := diameter.NewNode(diameter.Config{
		OriginHost: cfg.Diameter.OriginHost, OriginRealm: cfg.Diameter.OriginRealm, HostAliases: cfg.Diameter.Aliases,
		HostIPs: hostIPs, ProductName: cfg.Diameter.ProductName, VendorID: diameter.Vendor3GPP, FirmwareRevision: firmware(version),
		WatchdogInterval: cfg.Diameter.WatchdogInterval.Duration, RequestTimeout: cfg.Diameter.RequestTimeout.Duration,
		MaxInflight: cfg.Diameter.MaxInflight, AllowUnknownPeers: cfg.Diameter.AllowUnknownPeers, Peers: peers,
		Routes: cfg.Diameter.Routes, ServesRealm: pol.ServesRealm, Logger: log, DSCP: cfg.Diameter.DSCP,
	})
	node.SetHooks(diameter.Hooks{
		OnMessage: func(in bool, p *diameter.Peer, msg *diameter.Message) {
			name := p.Host()
			if name == "" {
				name = p.RemoteAddr
			}
			tr.Record(in, name, msg)
		},
		OnRequest: func(p *diameter.Peer, req, ans *diameter.Message, d time.Duration, inbound bool, err error) {
			dir, result := "out", "error"
			if inbound {
				dir = "in"
			}
			if ans != nil {
				c, _, _ := ans.ResultCodes()
				result = strconv.Itoa(int(c))
			}
			app, cmd := diameter.AppName(req.AppID), diameter.CommandAbbrev(req.AppID, req.Code, true)
			m.DiameterRequests.WithLabelValues(app, cmd, result, dir).Inc()
			if d > 0 {
				m.DiameterLatency.WithLabelValues(app, cmd, dir).Observe(d.Seconds())
			}
		},
	})
	c := &core.Core{Cfg: cfg, Store: st, Policy: pol, Node: node, Metrics: m, Trace: tr, Log: log, Version: version, Started: time.Now()}
	s6aH := s6a.Register(c)
	cx.Register(c)
	sh.Register(c)
	swx.Register(c, s6aH)
	zh.Register(c)
	s6c.Register(c)

	s := &Server{Cfg: cfg, Core: c, Log: log, masterKey: key}
	s.Bus = events.New(st, log, events.Config{Retention: cfg.Events.Retention.Duration})
	c.Events = s.Bus
	if cfg.PCRF.Enabled {
		s.PCRF = pcrf.Register(c, cfg.PCRF)
	}
	if cfg.GSUP.Enabled {
		s.GSUP = gsup.New(c, cfg.GSUP)
	}
	if cfg.FiveG.UDM.Enabled {
		s.UDM = udm.New(c, cfg.FiveG.UDM)
	}
	if cfg.Replication.Enabled {
		s.Repl = replication.New(st, cfg.Replication, cfg.Site.ID, log, m)
	}
	s.API = api.New(c, s.Repl, web.FS(), key)
	s.API.Diameter = s.listening.Load
	s.API.Backups = s
	s.API.Bus = s.Bus
	if s.PCRF != nil {
		s.API.Usage = s.PCRF
	}
	return s, nil
}

func firmware(v string) uint32 {
	var maj, min, pat uint32
	fmt.Sscanf(strings.TrimPrefix(v, "v"), "%d.%d.%d", &maj, &min, &pat)
	return maj*10000 + min*100 + pat
}

// masterKey resolves the sealing key. For SQLite labs without a configured
// key, one is generated once and stored beside the database with mode 0600.
func masterKey(cfg *config.Config, log *slog.Logger) ([]byte, error) {
	k, err := cfg.MasterKeyBytes()
	if err != nil || k != nil {
		return k, err
	}
	if cfg.Database.Driver != "" && cfg.Database.Driver != "sqlite" {
		return nil, errors.New("security.master_key (or HSS_MASTER_KEY) is required with a shared database")
	}
	dsn := strings.TrimPrefix(cfg.Database.DSN, "file:")
	dsn, _, _ = strings.Cut(dsn, "?")
	if dsn == "" || strings.HasPrefix(dsn, ":memory:") {
		k = make([]byte, 32)
		_, _ = rand.Read(k)
		return k, nil
	}
	path := dsn + ".key"
	if b, err := os.ReadFile(path); err == nil {
		k, err = hex.DecodeString(strings.TrimSpace(string(b)))
		if err != nil || len(k) != 32 {
			return nil, fmt.Errorf("invalid key file %s", path)
		}
		return k, nil
	}
	k = make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, []byte(hex.EncodeToString(k)+"\n"), 0o600); err != nil {
		return nil, err
	}
	log.Warn("generated a local master key for sealing subscriber keys; set HSS_MASTER_KEY in production", "file", path)
	return k, nil
}

func loadPool(file string) (*x509.CertPool, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("no certificates in %s", file)
	}
	return p, nil
}

func serverTLS(f *config.TLSFiles) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(f.Cert, f.Key)
	if err != nil {
		return nil, err
	}
	c := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	if f.ClientCA != "" {
		if c.ClientCAs, err = loadPool(f.ClientCA); err != nil {
			return nil, err
		}
		c.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return c, nil
}

func clientTLS(f *config.TLSFiles) (*tls.Config, error) {
	c := &tls.Config{MinVersion: tls.VersionTLS12}
	if f.Cert != "" {
		cert, err := tls.LoadX509KeyPair(f.Cert, f.Key)
		if err != nil {
			return nil, err
		}
		c.Certificates = []tls.Certificate{cert}
	}
	if f.CA != "" {
		var err error
		if c.RootCAs, err = loadPool(f.CA); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// Start opens listeners, connects configured peers and starts background work.
func (s *Server) Start(ctx context.Context) error {
	ctx, s.cancel = context.WithCancel(ctx)
	if err := s.bootstrapAdmin(ctx); err != nil {
		return err
	}
	go s.Bus.Run(ctx)
	for _, l := range s.Cfg.Diameter.Listen {
		var tc *tls.Config
		if l.Transport == "tls" {
			if l.TLS == nil {
				return fmt.Errorf("diameter tls listener %s needs tls.cert and tls.key", l.Address)
			}
			var err error
			if tc, err = serverTLS(l.TLS); err != nil {
				return err
			}
		}
		addr, err := s.Core.Node.Listen(l.Transport, l.Address, tc)
		if err != nil {
			return fmt.Errorf("diameter listen %s %s: %w", l.Transport, l.Address, err)
		}
		s.DiameterAddrs = append(s.DiameterAddrs, addr)
	}
	s.listening.Store(true)
	s.Core.Node.Start()
	if s.GSUP != nil {
		addr, err := s.GSUP.Listen(s.Cfg.GSUP.Listen)
		if err != nil {
			return fmt.Errorf("gsup listen %s: %w", s.Cfg.GSUP.Listen, err)
		}
		s.GSUPAddr = addr
	}
	if s.UDM != nil {
		addr, err := s.UDM.Listen(ctx, s.Cfg.FiveG.UDM.Listen)
		if err != nil {
			return fmt.Errorf("udm listen %s: %w", s.Cfg.FiveG.UDM.Listen, err)
		}
		s.UDMAddr = addr
	}
	if s.Repl != nil {
		s.Repl.Run(ctx)
	}
	h := s.API.Handler()
	s.httpSrv = &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second}
	if t := s.Cfg.HTTP.TLS; t != nil {
		cert, err := tls.LoadX509KeyPair(t.Cert, t.Key)
		if err != nil {
			return fmt.Errorf("http TLS credentials: %w", err)
		}
		s.httpSrv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}}
	}
	ln, err := net.Listen("tcp", s.Cfg.HTTP.Listen)
	if err != nil {
		return fmt.Errorf("http listen: %w", err)
	}
	s.HTTPAddr = ln.Addr()
	if addr := s.Cfg.HTTP.MetricsListen; addr != "" {
		metrics, err := net.Listen("tcp", addr)
		if err != nil {
			ln.Close()
			return fmt.Errorf("metrics listen: %w", err)
		}
		s.metricsSrv = &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second}
		go func() {
			if err := s.metricsSrv.Serve(metrics); err != nil && !errors.Is(err, http.ErrServerClosed) {
				s.Log.Error("metrics server stopped", "err", err)
			}
		}()
	}
	go func() {
		var err error
		if s.Cfg.HTTP.TLS != nil {
			err = s.httpSrv.ServeTLS(ln, "", "")
		} else {
			err = s.httpSrv.Serve(ln)
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.Log.Error("http server stopped", "err", err)
		}
	}()
	go s.peerGauge(ctx)
	go s.maintenance(ctx)
	if s.PCRF != nil {
		go s.PCRF.Run(ctx)
	}
	s.API.SetReady(true)
	s.Log.Info("Hyperion HSS started", "site", s.Cfg.Site.ID, "origin_host", s.Cfg.Diameter.OriginHost, "http", s.HTTPAddr.String(),
		"database", s.Core.Store.Driver(), "replication", s.Repl != nil, "pcrf", s.PCRF != nil, "gsup", s.GSUP != nil, "udm", s.UDM != nil)
	return nil
}

func (s *Server) peerGauge(ctx context.Context) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		counts := map[string]float64{"open": 0, "suspect": 0, "closed": 0, "wait-cer": 0, "wait-cea": 0}
		for _, p := range s.Core.Node.Peers() {
			counts[p.State]++
		}
		for k, v := range counts {
			s.Core.Metrics.DiameterPeers.WithLabelValues(k).Set(v)
		}
	}
}

func (s *Server) bootstrapAdmin(ctx context.Context) error {
	if _, n, err := store.List[model.User](ctx, s.Core.Store, store.Filter{Limit: 1}); err != nil || n > 0 {
		return err
	}
	pw := s.Cfg.Security.AdminPassword
	generated := pw == ""
	if generated {
		pw = secret.RandomHex(9)
	}
	hash, err := secret.HashPassword(pw)
	if err != nil {
		return err
	}
	u := &model.User{Username: s.Cfg.Security.AdminUser, Name: "Federation administrator", Role: model.RoleAdmin, PasswordHash: hash}
	if err := s.Core.Store.Put(ctx, u); err != nil {
		return err
	}
	if generated {
		// Keep the generated password out of logs, which are often shipped
		// elsewhere: with SQLite it goes to an owner-only file beside the
		// database.
		if path := s.initialPasswordFile(); path != "" {
			if err := os.WriteFile(path, []byte(pw+"\n"), 0o600); err == nil {
				s.Log.Warn("created the initial federation administrator; its password is in a file readable only by the service account and root. Change it after signing in, then delete the file",
					"username", u.Username, "file", path)
				return nil
			}
		}
		s.Log.Warn("created the initial federation administrator; change this password after signing in",
			"username", u.Username, "password", pw)
	} else {
		s.Log.Info("created the initial federation administrator", "username", u.Username)
	}
	return nil
}

// initialPasswordFile is where a generated first password is written: next
// to the SQLite database, or empty for other databases.
func (s *Server) initialPasswordFile() string {
	if d := s.Cfg.Database.Driver; d != "" && d != "sqlite" {
		return ""
	}
	dsn := strings.TrimPrefix(s.Cfg.Database.DSN, "file:")
	dsn, _, _ = strings.Cut(dsn, "?")
	if dsn == "" || strings.HasPrefix(dsn, ":memory:") {
		return ""
	}
	return filepath.Join(filepath.Dir(dsn), "initial-admin-password")
}

// Shutdown drains traffic: readiness fails first, peers receive DPR, then
// HTTP stops and the store closes. Calls after the first do nothing.
func (s *Server) Shutdown(ctx context.Context) {
	s.shutdownOnce.Do(func() { s.shutdown(ctx) })
}

func (s *Server) shutdown(ctx context.Context) {
	s.API.SetReady(false)
	s.Log.Info("shutting down: draining Diameter peers")
	if s.GSUP != nil {
		s.GSUP.Close()
	}
	if s.UDM != nil {
		s.UDM.Close(ctx)
	}
	s.Core.Node.Close(ctx)
	s.listening.Store(false)
	if s.httpSrv != nil {
		s.API.CloseStreams()
		_ = s.httpSrv.Shutdown(ctx)
	}
	if s.metricsSrv != nil {
		_ = s.metricsSrv.Shutdown(ctx)
	}
	if s.cancel != nil {
		s.cancel()
		select {
		case <-s.Bus.Done():
		case <-time.After(3 * time.Second):
		}
	}
	_ = s.Core.Store.Close()
}
