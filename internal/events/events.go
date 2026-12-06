// Package events collects subscriber events from every interface (S6a,
// GSUP, Cx, SWx, Nudm, Gx and the API), writes them to the activity log,
// streams them to console clients and delivers them to webhooks signed with
// HMAC-SHA256.
package events

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/model"
	"lodestarnetworks.co.uk/hyperion/internal/store"
)

// Types lists the events Hyperion emits, for the console and validation.
var Types = []string{
	"auth", "auth.failure", "auth.resync",
	"location.update", "location.cancel", "purge",
	"ims.register", "ims.deregister",
	"5g.register", "5g.deregister",
	"device.change", "imei.check",
	"policy.session.start", "policy.session.stop", "usage.exhausted", "usage.reset",
	"sms.mo", "sms.mt", "ussd",
	"subscriber.provisioned", "subscriber.created", "subscriber.updated", "subscriber.deleted",
	"pcscf.restoration",
}

// Config tunes the bus.
type Config struct {
	Retention time.Duration // activity log retention, default 30 days
}

// Delivery records one webhook delivery attempt sequence.
type Delivery struct {
	ID       string    `json:"id"`
	Time     time.Time `json:"time"`
	Event    string    `json:"event"`
	IMSI     string    `json:"imsi,omitempty"`
	Status   int       `json:"status,omitempty"`
	Error    string    `json:"error,omitempty"`
	Attempts int       `json:"attempts"`
	Millis   int64     `json:"ms"`
}

// Listener receives live events.
type Listener struct {
	C       chan model.Event
	members []string
	imsi    string
}

type job struct {
	hook *model.Webhook
	ev   model.Event
}

// Bus is the event pipeline.
type Bus struct {
	st      *store.Store
	log     *slog.Logger
	cfg     Config
	in      chan model.Event
	queue   chan job
	client  *http.Client
	dropped atomic.Uint64
	sent    atomic.Uint64
	failed  atomic.Uint64

	stopped chan struct{}

	mu      sync.Mutex
	live    map[*Listener]struct{}
	hooks   []*model.Webhook
	hooksAt time.Time
	deliv   map[string][]Delivery
}

// New creates a bus; call Run to start it.
func New(st *store.Store, log *slog.Logger, cfg Config) *Bus {
	if cfg.Retention <= 0 {
		cfg.Retention = 30 * 24 * time.Hour
	}
	return &Bus{st: st, log: log.With("component", "events"), cfg: cfg, in: make(chan model.Event, 4096),
		queue: make(chan job, 4096), client: &http.Client{Timeout: 10 * time.Second},
		live: map[*Listener]struct{}{}, deliv: map[string][]Delivery{}, stopped: make(chan struct{})}
}

// Done is closed once Run has flushed the activity log and returned.
func (b *Bus) Done() <-chan struct{} { return b.stopped }

// Publish queues an event without blocking; events are dropped (and
// counted) when the pipeline is saturated.
func (b *Bus) Publish(e model.Event) {
	select {
	case b.in <- e:
	default:
		b.dropped.Add(1)
	}
}

// Stats reports pipeline counters.
func (b *Bus) Stats() map[string]uint64 {
	return map[string]uint64{"dropped": b.dropped.Load(), "webhooks_sent": b.sent.Load(), "webhooks_failed": b.failed.Load()}
}

// Run writes the activity log, fans events out and delivers webhooks until
// ctx ends.
func (b *Bus) Run(ctx context.Context) {
	defer close(b.stopped)
	for range 4 {
		go b.worker(ctx)
	}
	flushT := time.NewTicker(500 * time.Millisecond)
	pruneT := time.NewTicker(time.Hour)
	defer flushT.Stop()
	defer pruneT.Stop()
	var batch []model.Event
	flush := func() {
		if len(batch) == 0 {
			return
		}
		wctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		if err := b.st.InsertEvents(wctx, batch); err != nil {
			b.log.Warn("activity log write failed", "events", len(batch), "err", err)
		}
		cancel()
		batch = batch[:0]
	}
	for {
		select {
		case <-ctx.Done():
			for {
				select {
				case e := <-b.in:
					batch = append(batch, e)
				default:
					flush()
					return
				}
			}
		case e := <-b.in:
			batch = append(batch, e)
			b.fanout(e)
			b.dispatch(ctx, e)
			if len(batch) >= 256 {
				flush()
			}
		case <-flushT.C:
			flush()
		case <-pruneT.C:
			if n, err := b.st.PruneEvents(ctx, time.Now().Add(-b.cfg.Retention)); err == nil && n > 0 {
				b.log.Info("activity log pruned", "events", n)
			}
		}
	}
}

// Listen registers a live listener scoped to members (nil: all) and,
// optionally, one IMSI. Call the returned function to stop.
func (b *Bus) Listen(members []string, imsi string) (*Listener, func()) {
	l := &Listener{C: make(chan model.Event, 256), members: members, imsi: imsi}
	b.mu.Lock()
	b.live[l] = struct{}{}
	b.mu.Unlock()
	return l, func() {
		b.mu.Lock()
		delete(b.live, l)
		b.mu.Unlock()
	}
}

func (b *Bus) fanout(e model.Event) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for l := range b.live {
		if l.imsi != "" && l.imsi != e.IMSI || len(l.members) > 0 && !slices.Contains(l.members, e.MemberID) {
			continue
		}
		select {
		case l.C <- e:
		default:
		}
	}
}

// Invalidate reloads webhook definitions on the next event.
func (b *Bus) Invalidate() {
	b.mu.Lock()
	b.hooksAt = time.Time{}
	b.mu.Unlock()
}

func (b *Bus) webhooks(ctx context.Context) []*model.Webhook {
	b.mu.Lock()
	defer b.mu.Unlock()
	if time.Since(b.hooksAt) < 15*time.Second {
		return b.hooks
	}
	hooks, _, err := store.List[model.Webhook](ctx, b.st, store.Filter{})
	if err == nil {
		b.hooks, b.hooksAt = hooks, time.Now()
	}
	return b.hooks
}

func (b *Bus) dispatch(ctx context.Context, e model.Event) {
	for _, h := range b.webhooks(ctx) {
		if !h.Enabled || h.MemberID != "" && h.MemberID != e.MemberID || !h.Wants(e.Type) {
			continue
		}
		select {
		case b.queue <- job{hook: h, ev: e}:
		default:
			b.dropped.Add(1)
		}
	}
}

func (b *Bus) worker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case j := <-b.queue:
			b.deliver(ctx, j.hook, j.ev)
		}
	}
}

// Envelope is the JSON body of a webhook delivery.
type Envelope struct {
	ID    string      `json:"id"`
	Type  string      `json:"type"`
	Time  time.Time   `json:"time"`
	Event model.Event `json:"event"`
}

// Sign computes the X-Hyperion-Signature header: HMAC-SHA256 over the
// timestamp, a dot and the body.
func Sign(secret string, ts int64, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	fmt.Fprintf(mac, "%d.", ts)
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func newID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// deliver posts one event, retrying twice with backoff.
func (b *Bus) deliver(ctx context.Context, h *model.Webhook, e model.Event) Delivery {
	d := Delivery{ID: newID(), Time: time.Now().UTC(), Event: e.Type, IMSI: e.IMSI}
	body, _ := json.Marshal(Envelope{ID: d.ID, Type: e.Type, Time: e.Time, Event: e})
	start := time.Now()
	for attempt, wait := range []time.Duration{0, 2 * time.Second, 10 * time.Second} {
		if wait > 0 {
			select {
			case <-ctx.Done():
				return d
			case <-time.After(wait):
			}
		}
		d.Attempts = attempt + 1
		d.Status, d.Error = b.post(ctx, h, d.ID, e.Type, body)
		if d.Error == "" && d.Status/100 == 2 {
			break
		}
	}
	d.Millis = time.Since(start).Milliseconds()
	if d.Error == "" && d.Status/100 == 2 {
		b.sent.Add(1)
	} else {
		b.failed.Add(1)
		b.log.Warn("webhook delivery failed", "webhook", h.ID, "event", e.Type, "status", d.Status, "err", d.Error)
	}
	b.mu.Lock()
	list := append([]Delivery{d}, b.deliv[h.ID]...)
	if len(list) > 25 {
		list = list[:25]
	}
	b.deliv[h.ID] = list
	b.mu.Unlock()
	return d
}

func (b *Bus) post(ctx context.Context, h *model.Webhook, id, typ string, body []byte) (int, string) {
	rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodPost, h.URL, bytes.NewReader(body))
	if err != nil {
		return 0, err.Error()
	}
	ts := time.Now().Unix()
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Hyperion-HSS")
	req.Header.Set("X-Hyperion-Event", typ)
	req.Header.Set("X-Hyperion-Delivery", id)
	req.Header.Set("X-Hyperion-Timestamp", strconv.FormatInt(ts, 10))
	if h.Secret != "" {
		req.Header.Set("X-Hyperion-Signature", Sign(h.Secret, ts, body))
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return resp.StatusCode, resp.Status
	}
	return resp.StatusCode, ""
}

// Test sends a test event to a webhook synchronously.
func (b *Bus) Test(ctx context.Context, h *model.Webhook) Delivery {
	return b.deliver(ctx, h, model.Event{Type: "test", Time: time.Now().UTC(), MemberID: h.MemberID,
		Data: map[string]any{"message": "Hyperion HSS webhook test"}})
}

// Deliveries returns the recent deliveries of a webhook, newest first.
func (b *Bus) Deliveries(id string) []Delivery {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]Delivery{}, b.deliv[id]...)
}
