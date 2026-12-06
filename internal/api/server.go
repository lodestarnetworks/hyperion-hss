// Package api serves the operator REST API, the web console, health probes
// and the replication feed.
package api

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"lodestarnetworks.co.uk/hyperion/internal/events"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"

	"lodestarnetworks.co.uk/hyperion/internal/core"
	"lodestarnetworks.co.uk/hyperion/internal/federation"
	"lodestarnetworks.co.uk/hyperion/internal/model"
	"lodestarnetworks.co.uk/hyperion/internal/replication"
	"lodestarnetworks.co.uk/hyperion/internal/secret"
	"lodestarnetworks.co.uk/hyperion/internal/store"
)

// Principal is an authenticated operator or API key.
type Principal struct {
	Name   string `json:"name"`
	Role   string `json:"role"`
	Member string `json:"member_id,omitempty"`
	Kind   string `json:"kind"`
}

// CanWrite reports whether the principal may modify data.
func (p *Principal) CanWrite() bool { return p.Role == model.RoleAdmin || p.Role == model.RoleOperator }

// FederationAdmin reports a federation-wide administrator.
func (p *Principal) FederationAdmin() bool { return p.Role == model.RoleAdmin && p.Member == "" }

// Allows reports whether the principal may see a member's data.
func (p *Principal) Allows(member string) bool { return p.Member == "" || p.Member == member }

// Server is the HTTP API.
type Server struct {
	c          *core.Core
	repl       *replication.Replicator
	ui         fs.FS
	log        *slog.Logger
	sessionKey []byte
	ready      atomic.Bool
	limiter    *limiter
	Diameter   func() bool // reports whether Diameter listeners are up
	Backups    BackupService
	Bus        *events.Bus
	Usage      UsageService
	routeTable []routeInfo

	streamsOnce, closeOnce sync.Once
	streams                chan struct{}
}

// streamsDone is closed when shutdown begins.
func (s *Server) streamsDone() <-chan struct{} {
	s.streamsOnce.Do(func() { s.streams = make(chan struct{}) })
	return s.streams
}

// CloseStreams ends every open event stream. Streams never finish on their
// own, so without this an open console page holds HTTP shutdown until its
// deadline.
func (s *Server) CloseStreams() {
	s.streamsDone()
	s.closeOnce.Do(func() { close(s.streams) })
}

// New creates the API server. masterKey may be nil (sessions then do not
// survive restarts or span replicas).
func New(c *core.Core, repl *replication.Replicator, ui fs.FS, masterKey []byte) *Server {
	s := &Server{c: c, repl: repl, ui: ui, log: c.Log.With("component", "api"), limiter: newLimiter()}
	if len(masterKey) > 0 {
		m := hmac.New(sha256.New, masterKey)
		m.Write([]byte("hyperion-hss session key v1"))
		s.sessionKey = m.Sum(nil)
	} else {
		s.sessionKey = make([]byte, 32)
		_, _ = rand.Read(s.sessionKey)
	}
	return s
}

// SetReady toggles readiness (used during startup and graceful shutdown).
func (s *Server) SetReady(v bool) { s.ready.Store(v) }

// Handler returns the root HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, map[string]string{"status": "ok"}) })
	mux.HandleFunc("GET /readyz", s.readyz)
	mux.Handle("GET /metrics", promhttp.HandlerFor(s.c.Metrics.Registry, promhttp.HandlerOpts{}))
	if s.repl != nil {
		mux.HandleFunc("GET /internal/v1/replication/changes", s.repl.HandleChanges)
		mux.HandleFunc("GET /internal/v1/replication/snapshot", s.repl.HandleSnapshot)
	}
	mux.HandleFunc("POST /api/v1/auth/login", s.login)
	mux.HandleFunc("POST /api/v1/auth/logout", s.logout)
	s.routes(mux)
	s.vcRoutes(mux)
	mux.HandleFunc("GET /api/v1/openapi.json", s.openAPI)
	if s.ui != nil {
		files := http.FileServerFS(s.ui)
		index := s.indexHTML()
		mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
			if !strings.HasPrefix(r.URL.Path, "/assets/") {
				// The SPA shell is never cached; it references content-hashed assets.
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.Header().Set("Cache-Control", "no-cache")
				_, _ = w.Write(index)
				return
			}
			w.Header().Set("Cache-Control", "public, max-age=86400")
			files.ServeHTTP(w, r)
		})
	}
	return s.secure(mux)
}

// indexHTML returns index.html with asset URLs suffixed by a content hash so
// browsers fetch new assets as soon as a new build is deployed.
func (s *Server) indexHTML() []byte {
	idx, err := fs.ReadFile(s.ui, "index.html")
	if err != nil {
		return []byte("console unavailable")
	}
	for _, a := range []string{"/assets/app.js", "/assets/app.css"} {
		b, _ := fs.ReadFile(s.ui, strings.TrimPrefix(a, "/"))
		sum := sha256.Sum256(b)
		v := base64.RawURLEncoding.EncodeToString(sum[:6])
		idx = []byte(strings.ReplaceAll(string(idx), `"`+a+`"`, `"`+a+"?v="+v+`"`))
	}
	return idx
}

func (s *Server) secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'")
		defer func() {
			if v := recover(); v != nil {
				s.log.Error("http handler panic", "path", r.URL.Path, "panic", v)
				writeErr(w, http.StatusInternalServerError, "internal error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (s *Server) readyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	checks := map[string]string{"ready": "ok", "database": "ok", "diameter": "ok"}
	code := 200
	if !s.ready.Load() {
		checks["ready"], code = "starting or draining", 503
	}
	if err := s.c.Store.Ping(ctx); err != nil {
		checks["database"], code = err.Error(), 503
	}
	if s.Diameter != nil && !s.Diameter() {
		checks["diameter"], code = "listeners not started", 503
	}
	writeJSON(w, code, checks)
}

// --- JSON helpers -------------------------------------------------------------

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

type apiError struct {
	Error    string   `json:"error"`
	Problems []string `json:"problems,omitempty"`
}

func writeErr(w http.ResponseWriter, code int, msg string, problems ...string) {
	writeJSON(w, code, apiError{Error: msg, Problems: problems})
}

// fail maps domain errors to HTTP responses.
func (s *Server) fail(w http.ResponseWriter, err error) {
	var ve *federation.ValidationError
	var ce *store.ConflictError
	switch {
	case errors.As(err, &ve):
		writeErr(w, http.StatusUnprocessableEntity, "validation failed", ve.Problems...)
	case errors.As(err, &ce):
		writeErr(w, http.StatusConflict, ce.Error())
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, "not found")
	case errors.Is(err, federation.ErrScope):
		writeErr(w, http.StatusForbidden, err.Error())
	default:
		s.log.Error("api error", "err", err)
		writeErr(w, http.StatusInternalServerError, err.Error())
	}
}

func readJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 8<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return &federation.ValidationError{Problems: []string{"invalid JSON: " + err.Error()}}
	}
	return nil
}

func queryInt(r *http.Request, k string, def int) int {
	if v, err := strconv.Atoi(r.URL.Query().Get(k)); err == nil {
		return v
	}
	return def
}

// --- Authentication ----------------------------------------------------------------

const cookieName = "hyperion_session"

type session struct {
	User   string `json:"u"`
	Role   string `json:"r"`
	Member string `json:"m,omitempty"`
	Exp    int64  `json:"e"`
}

func (s *Server) sign(sess session) string {
	b, _ := json.Marshal(sess)
	payload := base64.RawURLEncoding.EncodeToString(b)
	m := hmac.New(sha256.New, s.sessionKey)
	m.Write([]byte(payload))
	return payload + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (s *Server) verify(tok string) (*session, bool) {
	payload, sig, ok := strings.Cut(tok, ".")
	if !ok {
		return nil, false
	}
	m := hmac.New(sha256.New, s.sessionKey)
	m.Write([]byte(payload))
	want := m.Sum(nil)
	got, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil || !hmac.Equal(got, want) {
		return nil, false
	}
	b, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return nil, false
	}
	var sess session
	if json.Unmarshal(b, &sess) != nil || time.Now().Unix() > sess.Exp {
		return nil, false
	}
	return &sess, true
}

type ctxKey struct{}

func principalOf(r *http.Request) *Principal {
	p, _ := r.Context().Value(ctxKey{}).(*Principal)
	return p
}

// authenticate resolves the caller from an API key or session cookie.
func (s *Server) authenticate(r *http.Request) (*Principal, bool) {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		tok := strings.TrimPrefix(h, "Bearer ")
		_, id, err := s.c.Store.Owner(r.Context(), "api_key", secret.HashToken(tok))
		if err != nil {
			return nil, false
		}
		k, err := store.Get[model.APIKey](r.Context(), s.c.Store, id)
		if err != nil {
			return nil, false
		}
		return &Principal{Name: "key:" + k.Name, Role: k.Role, Member: k.MemberID, Kind: "api_key"}, true
	}
	c, err := r.Cookie(cookieName)
	if err != nil {
		return nil, false
	}
	sess, ok := s.verify(c.Value)
	if !ok {
		return nil, false
	}
	// Cookie-authenticated writes must carry the CSRF header.
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get("X-HSS-CSRF") != "1" {
		return nil, false
	}
	return &Principal{Name: sess.User, Role: sess.Role, Member: sess.Member, Kind: "user"}, true
}

type handler func(w http.ResponseWriter, r *http.Request, p *Principal)

// authed wraps a handler with authentication; write requires admin/operator,
// admin requires the admin role.
func (s *Server) authed(level string, h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := s.authenticate(r)
		if !ok {
			writeErr(w, http.StatusUnauthorized, "authentication required")
			return
		}
		switch level {
		case "write":
			if !p.CanWrite() {
				writeErr(w, http.StatusForbidden, "read-only account")
				return
			}
		case "admin":
			if p.Role != model.RoleAdmin {
				writeErr(w, http.StatusForbidden, "administrator role required")
				return
			}
		case "federation":
			if !p.FederationAdmin() {
				writeErr(w, http.StatusForbidden, "federation administrator required")
				return
			}
		}
		ctx := store.WithActor(context.WithValue(r.Context(), ctxKey{}, p), p.Name)
		h(w, r.WithContext(ctx), p)
	}
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	if !s.limiter.allow(ip) {
		writeErr(w, http.StatusTooManyRequests, "too many login attempts; wait a minute")
		return
	}
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := readJSON(r, &body); err != nil {
		s.fail(w, err)
		return
	}
	u, err := store.Get[model.User](r.Context(), s.c.Store, body.Username)
	if err != nil || u.Disabled || !secret.CheckPassword(u.PasswordHash, body.Password) {
		s.c.Audit(r.Context(), body.Username, "", "login_failed", "user", body.Username, ip)
		writeErr(w, http.StatusUnauthorized, "invalid username or password")
		return
	}
	now := time.Now().UTC()
	u.LastLogin = &now
	_ = s.c.Store.Put(r.Context(), u)
	ttl := s.c.Cfg.Security.SessionTTL.Duration
	if ttl <= 0 {
		ttl = 12 * time.Hour
	}
	tok := s.sign(session{User: u.Username, Role: u.Role, Member: u.MemberID, Exp: now.Add(ttl).Unix()})
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: tok, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode,
		Secure: s.c.Cfg.Security.CookieSecure || r.TLS != nil, Expires: now.Add(ttl)})
	s.c.Audit(r.Context(), u.Username, u.MemberID, "login", "user", u.Username, ip)
	writeJSON(w, 200, Principal{Name: u.Username, Role: u.Role, Member: u.MemberID, Kind: "user"})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", HttpOnly: true, MaxAge: -1, SameSite: http.SameSiteStrictMode})
	writeJSON(w, 200, map[string]string{"status": "signed out"})
}

type limiter struct {
	mu   sync.Mutex
	hits map[string][]time.Time
}

func newLimiter() *limiter { return &limiter{hits: map[string][]time.Time{}} }

func (l *limiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	var recent []time.Time
	for _, t := range l.hits[key] {
		if now.Sub(t) < time.Minute {
			recent = append(recent, t)
		}
	}
	if len(recent) >= 10 {
		l.hits[key] = recent
		return false
	}
	l.hits[key] = append(recent, now)
	return true
}
