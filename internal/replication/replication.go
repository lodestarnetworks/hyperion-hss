// Package replication keeps HSS sites in active-active synchronisation by
// pulling each peer's change journal. Documents converge with last-writer-
// wins on hybrid-logical-clock versions; authentication SQNs use max-merge,
// and per-site SQN array indexes (IND) make concurrent vector generation at
// different sites safe. A site that is new, or whose watermark has fallen
// behind journal retention, bootstraps from a full snapshot.
package replication

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/config"
	"lodestarnetworks.co.uk/hyperion/internal/metrics"
	"lodestarnetworks.co.uk/hyperion/internal/store"
)

// PeerStatus reports replication health for one peer site.
type PeerStatus struct {
	ID          string    `json:"id"`
	URL         string    `json:"url"`
	State       string    `json:"state"` // syncing | healthy | degraded | bootstrapping
	LastAttempt time.Time `json:"last_attempt,omitempty"`
	LastSuccess time.Time `json:"last_success,omitempty"`
	LastError   string    `json:"last_error,omitempty"`
	Watermark   int64     `json:"watermark"`
	RemoteHead  int64     `json:"remote_head"`
	Applied     uint64    `json:"applied"`
	Bootstraps  int       `json:"bootstraps"`
	LagSeconds  float64   `json:"lag_seconds"`
}

// Replicator pulls changes from peer sites and serves the local feed.
type Replicator struct {
	st      *store.Store
	cfg     config.Replication
	site    string
	log     *slog.Logger
	metrics *metrics.Metrics
	client  *http.Client

	mu     sync.Mutex
	status map[string]*PeerStatus
}

// New creates a replicator.
func New(st *store.Store, cfg config.Replication, site string, log *slog.Logger, m *metrics.Metrics) *Replicator {
	r := &Replicator{st: st, cfg: cfg, site: site, log: log.With("component", "replication"), metrics: m,
		client: &http.Client{Timeout: 60 * time.Second}, status: map[string]*PeerStatus{}}
	for _, p := range cfg.Peers {
		r.status[p.ID] = &PeerStatus{ID: p.ID, URL: p.URL, State: "syncing"}
	}
	return r
}

// Status returns a snapshot of peer replication health.
func (r *Replicator) Status() []PeerStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]PeerStatus, 0, len(r.status))
	for _, p := range r.cfg.Peers {
		s := *r.status[p.ID]
		if !s.LastSuccess.IsZero() {
			s.LagSeconds = time.Since(s.LastSuccess).Seconds()
			stale := 3 * r.cfg.Interval.Duration
			if stale < 6*time.Second {
				stale = 6 * time.Second
			}
			if s.State == "healthy" && time.Since(s.LastSuccess) > stale {
				s.State = "degraded"
			}
		}
		out = append(out, s)
	}
	return out
}

// Enabled reports whether replication is configured.
func (r *Replicator) Enabled() bool { return r.cfg.Enabled }

// Run pulls from every peer until ctx ends, and prunes the local journal.
func (r *Replicator) Run(ctx context.Context) {
	for _, p := range r.cfg.Peers {
		go r.loop(ctx, p)
	}
	go func() {
		t := time.NewTicker(time.Hour)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if n, err := r.st.Prune(ctx, time.Now().Add(-r.cfg.Retention.Duration)); err == nil && n > 0 {
					r.log.Info("pruned replication journal", "entries", n)
				}
			}
		}
	}()
}

func (r *Replicator) loop(ctx context.Context, p config.SitePeer) {
	interval := r.cfg.Interval.Duration
	if interval <= 0 {
		interval = 2 * time.Second
	}
	for {
		more, err := r.pull(ctx, p)
		r.mu.Lock()
		s := r.status[p.ID]
		s.LastAttempt = time.Now()
		if err != nil {
			s.LastError, s.State = err.Error(), "degraded"
		} else {
			s.LastError, s.LastSuccess = "", time.Now()
			if s.State != "bootstrapping" {
				s.State = "healthy"
			}
		}
		lag := time.Since(s.LastSuccess).Seconds()
		r.mu.Unlock()
		if r.metrics != nil && !s.LastSuccess.IsZero() {
			r.metrics.ReplicationLag.WithLabelValues(p.ID).Set(lag)
		}
		if err != nil {
			r.log.Debug("replication pull failed", "peer", p.ID, "err", err)
		}
		wait := interval
		if more {
			wait = 0
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

type feed struct {
	Site    string         `json:"site"`
	Head    int64          `json:"head"`
	First   int64          `json:"first"`
	Changes []store.Change `json:"changes"`
}

func (r *Replicator) get(ctx context.Context, url string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+r.cfg.Token)
	req.Header.Set("X-HSS-Site", r.site)
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("peer answered %s", resp.Status)
	}
	return resp, nil
}

func (r *Replicator) pull(ctx context.Context, p config.SitePeer) (bool, error) {
	key := "replication.watermark." + p.ID
	wm := int64(0)
	if v, err := r.st.GetMeta(ctx, key); err == nil {
		wm, _ = strconv.ParseInt(v, 10, 64)
	}
	base := strings.TrimSuffix(p.URL, "/")
	resp, err := r.get(ctx, fmt.Sprintf("%s/internal/v1/replication/changes?after=%d&limit=1000&site=%s", base, wm, r.site))
	if err != nil {
		return false, err
	}
	var f feed
	err = json.NewDecoder(resp.Body).Decode(&f)
	resp.Body.Close()
	if err != nil {
		return false, err
	}
	r.setStatus(p.ID, func(s *PeerStatus) { s.RemoteHead, s.Watermark = f.Head, wm })
	if wm == 0 && f.Head > 0 || wm > 0 && f.First > wm+1 {
		return true, r.bootstrap(ctx, p, key)
	}
	var applied uint64
	for _, c := range f.Changes {
		ok, err := r.st.ApplyChange(ctx, c)
		if err != nil {
			return false, fmt.Errorf("apply %s/%s: %w", c.Kind, c.ID, err)
		}
		if ok {
			applied++
		}
		wm = c.Seq
	}
	if len(f.Changes) > 0 {
		if err := r.st.SetMeta(ctx, key, strconv.FormatInt(wm, 10)); err != nil {
			return false, err
		}
	} else if f.Head > wm {
		// The peer skipped entries originated here; advance past them.
		wm = f.Head
		_ = r.st.SetMeta(ctx, key, strconv.FormatInt(wm, 10))
	}
	r.setStatus(p.ID, func(s *PeerStatus) { s.Watermark = wm; s.Applied += applied })
	if r.metrics != nil && applied > 0 {
		r.metrics.ReplicationApply.WithLabelValues(p.ID).Add(float64(applied))
	}
	return len(f.Changes) == 1000, nil
}

func (r *Replicator) setStatus(id string, fn func(*PeerStatus)) {
	r.mu.Lock()
	fn(r.status[id])
	r.mu.Unlock()
}

func (r *Replicator) bootstrap(ctx context.Context, p config.SitePeer, key string) error {
	r.setStatus(p.ID, func(s *PeerStatus) { s.State = "bootstrapping"; s.Bootstraps++ })
	r.log.Info("bootstrapping from peer snapshot", "peer", p.ID)
	resp, err := r.get(ctx, strings.TrimSuffix(p.URL, "/")+"/internal/v1/replication/snapshot")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	var head int64 = -1
	var n uint64
	for sc.Scan() {
		if head < 0 {
			var h struct{ Head int64 }
			if err := json.Unmarshal(sc.Bytes(), &h); err != nil {
				return err
			}
			head = h.Head
			continue
		}
		var c store.Change
		if err := json.Unmarshal(sc.Bytes(), &c); err != nil {
			return err
		}
		if _, err := r.st.ApplyChange(ctx, c); err != nil {
			return err
		}
		n++
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if head < 0 {
		return errors.New("empty snapshot")
	}
	r.log.Info("bootstrap complete", "peer", p.ID, "documents", n, "head", head)
	r.setStatus(p.ID, func(s *PeerStatus) { s.State = "healthy"; s.Applied += n; s.Watermark = head })
	return r.st.SetMeta(ctx, key, strconv.FormatInt(head, 10))
}

func (r *Replicator) authorized(req *http.Request) bool {
	tok := strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")
	return r.cfg.Token != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(r.cfg.Token)) == 1
}

// HandleChanges serves the change feed to peer sites.
func (r *Replicator) HandleChanges(w http.ResponseWriter, req *http.Request) {
	if !r.authorized(req) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	after, _ := strconv.ParseInt(req.URL.Query().Get("after"), 10, 64)
	limit, _ := strconv.Atoi(req.URL.Query().Get("limit"))
	ctx := req.Context()
	head, _ := r.st.LastSeq(ctx)
	first, _ := r.st.FirstSeq(ctx)
	ch, err := r.st.Changes(ctx, after, limit, req.URL.Query().Get("site"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if ch == nil {
		ch = []store.Change{}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(feed{Site: r.site, Head: head, First: first, Changes: ch})
}

// HandleSnapshot streams the full dataset as newline-delimited JSON.
func (r *Replicator) HandleSnapshot(w http.ResponseWriter, req *http.Request) {
	if !r.authorized(req) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	ctx := req.Context()
	head, _ := r.st.LastSeq(ctx)
	w.Header().Set("Content-Type", "application/x-ndjson")
	enc := json.NewEncoder(w)
	_ = enc.Encode(map[string]any{"head": head, "site": r.site})
	err := r.st.Snapshot(ctx, func(c store.Change) error { return enc.Encode(c) })
	if err != nil {
		r.log.Warn("snapshot stream failed", "err", err)
	}
}
