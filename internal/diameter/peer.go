package diameter

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// PeerState follows the RFC 6733 §5.6 peer state machine (simplified: no
// election because concurrent connections to one peer are tolerated).
type PeerState int32

const (
	StateClosed PeerState = iota
	StateWaitCEA
	StateWaitCER
	StateOpen
	StateSuspect
	StateClosing
)

func (s PeerState) String() string {
	return [...]string{"closed", "wait-cea", "wait-cer", "open", "suspect", "closing"}[s]
}

// ErrPeerClosed is returned for requests pending on a connection that closed.
var ErrPeerClosed = errors.New("diameter: peer connection closed")

// ErrNoRoute is returned when no open peer can carry a request.
var ErrNoRoute = errors.New("diameter: no route to destination")

// Peer is one transport connection to a Diameter peer.
type Peer struct {
	node       *Node
	conn       net.Conn
	Transport  string
	Initiator  bool
	Config     *PeerConfig
	RemoteAddr string
	log        *slog.Logger

	state atomic.Int32

	mu            sync.Mutex
	host, realm   string
	product       string
	vendorID      uint32
	originStateID uint32
	apps          map[uint32]bool
	pending       map[uint32]chan *Message
	hbh           uint32
	openedAt      time.Time
	dwPending     bool
	dwMisses      int
	discCause     int64

	lastRx  atomic.Int64
	rxCount atomic.Uint64
	txCount atomic.Uint64

	wmu       sync.Mutex
	done      chan struct{}
	closeOnce sync.Once
}

func newPeer(n *Node, conn net.Conn, transport string, initiator bool, pc *PeerConfig) *Peer {
	p := &Peer{
		node:       n,
		conn:       conn,
		Transport:  transport,
		Initiator:  initiator,
		Config:     pc,
		RemoteAddr: conn.RemoteAddr().String(),
		pending:    map[uint32]chan *Message{},
		hbh:        rand.Uint32(),
		done:       make(chan struct{}),
		discCause:  -1,
	}
	p.log = n.log.With("peer_addr", p.RemoteAddr, "transport", transport)
	p.lastRx.Store(time.Now().UnixNano())
	return p
}

// State returns the current peer state.
func (p *Peer) State() PeerState { return PeerState(p.state.Load()) }

func (p *Peer) setState(s PeerState) {
	if PeerState(p.state.Swap(int32(s))) != s && p.node.hooks.OnPeerState != nil {
		p.node.hooks.OnPeerState(p)
	}
}

// Host returns the peer's Origin-Host learned during capabilities exchange.
func (p *Peer) Host() string { p.mu.Lock(); defer p.mu.Unlock(); return p.host }

// Realm returns the peer's Origin-Realm.
func (p *Peer) Realm() string { p.mu.Lock(); defer p.mu.Unlock(); return p.realm }

// Supports reports whether an application was negotiated with this peer.
func (p *Peer) Supports(app uint32) bool {
	if app == AppCommon {
		return true
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.apps[app]
}

// Open reports whether the peer can carry application traffic.
func (p *Peer) Open() bool { return p.State() == StateOpen }

// Done is closed when the connection terminates.
func (p *Peer) Done() <-chan struct{} { return p.done }

// PeerInfo is a snapshot of a peer for status reporting.
type PeerInfo struct {
	Host          string    `json:"host"`
	Realm         string    `json:"realm"`
	Address       string    `json:"address"`
	Transport     string    `json:"transport"`
	State         string    `json:"state"`
	Initiator     bool      `json:"initiator"`
	Configured    bool      `json:"configured"`
	Applications  []string  `json:"applications"`
	Product       string    `json:"product,omitempty"`
	OriginStateID uint32    `json:"origin_state_id,omitempty"`
	OpenedAt      time.Time `json:"opened_at,omitempty"`
	LastActivity  time.Time `json:"last_activity,omitempty"`
	RxMessages    uint64    `json:"rx_messages"`
	TxMessages    uint64    `json:"tx_messages"`
}

// Info returns a status snapshot.
func (p *Peer) Info() PeerInfo {
	p.mu.Lock()
	defer p.mu.Unlock()
	var apps []string
	for id := range p.apps {
		if id != AppCommon {
			apps = append(apps, AppName(id))
		}
	}
	sort.Strings(apps)
	return PeerInfo{
		Host: p.host, Realm: p.realm, Address: p.RemoteAddr, Transport: p.Transport,
		State: p.State().String(), Initiator: p.Initiator, Configured: p.Config != nil,
		Applications: apps, Product: p.product, OriginStateID: p.originStateID,
		OpenedAt: p.openedAt, LastActivity: time.Unix(0, p.lastRx.Load()),
		RxMessages: p.rxCount.Load(), TxMessages: p.txCount.Load(),
	}
}

// write serialises and sends one message.
func (p *Peer) write(m *Message) error {
	b := m.Encode()
	p.wmu.Lock()
	_ = p.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err := p.conn.Write(b)
	p.wmu.Unlock()
	if err != nil {
		p.log.Warn("diameter write failed", "err", err)
		p.close()
		return err
	}
	p.txCount.Add(1)
	if h := p.node.hooks.OnMessage; h != nil {
		h(false, p, m)
	}
	return nil
}

// roundTrip sends a request on this connection and waits for its answer.
func (p *Peer) roundTrip(ctx context.Context, m *Message, force bool) (*Message, error) {
	ch := make(chan *Message, 1)
	p.mu.Lock()
	if !force && p.State() != StateOpen {
		p.mu.Unlock()
		return nil, ErrPeerClosed
	}
	p.hbh++
	m.HopByHop = p.hbh
	p.pending[m.HopByHop] = ch
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.pending, m.HopByHop)
		p.mu.Unlock()
	}()
	if err := p.write(m); err != nil {
		return nil, err
	}
	select {
	case a := <-ch:
		return a, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-p.done:
		return nil, ErrPeerClosed
	}
}

func (p *Peer) close() {
	p.closeOnce.Do(func() {
		p.setState(StateClosed)
		close(p.done)
		_ = p.conn.Close()
		p.node.removePeer(p)
		p.log.Info("diameter peer disconnected", "host", p.Host())
	})
}

// readLoop processes inbound messages until the connection fails.
func (p *Peer) readLoop() {
	defer p.close()
	for {
		raw, err := ReadMessage(p.conn)
		if err != nil {
			select {
			case <-p.done:
			default:
				if !errors.Is(err, net.ErrClosed) {
					p.log.Debug("diameter read ended", "err", err)
				}
			}
			return
		}
		p.lastRx.Store(time.Now().UnixNano())
		p.rxCount.Add(1)
		m, derr := Decode(raw)
		if m == nil {
			p.log.Warn("diameter decode failed; closing", "err", derr)
			return
		}
		if h := p.node.hooks.OnMessage; h != nil {
			h(true, p, m)
		}
		if m.IsRequest() {
			p.node.handleRequest(p, m, derr)
		} else {
			p.onAnswer(m)
		}
	}
}

func (p *Peer) onAnswer(m *Message) {
	if m.Code == CmdDeviceWatchdog {
		p.mu.Lock()
		p.dwPending, p.dwMisses = false, 0
		p.mu.Unlock()
		if p.State() == StateSuspect {
			p.setState(StateOpen)
		}
	}
	p.mu.Lock()
	ch := p.pending[m.HopByHop]
	delete(p.pending, m.HopByHop)
	p.mu.Unlock()
	if ch != nil {
		ch <- m
	} else if m.Code != CmdDeviceWatchdog {
		p.log.Debug("diameter answer without pending request", "code", m.Code, "hbh", m.HopByHop)
	}
}

// watchdog implements RFC 3539 device watchdog supervision.
func (p *Peer) watchdog() {
	tw := p.node.cfg.WatchdogInterval
	jitter := func() time.Duration { return tw - 2*time.Second + time.Duration(rand.Int64N(int64(4*time.Second))) }
	t := time.NewTimer(jitter())
	defer t.Stop()
	for {
		select {
		case <-p.done:
			return
		case <-t.C:
		}
		st := p.State()
		if st == StateOpen || st == StateSuspect {
			idle := time.Since(time.Unix(0, p.lastRx.Load()))
			p.mu.Lock()
			pending := p.dwPending
			if pending {
				p.dwMisses++
			}
			misses := p.dwMisses
			p.mu.Unlock()
			switch {
			case pending && misses >= 2:
				p.log.Warn("diameter watchdog expired; closing connection", "host", p.Host())
				p.close()
				return
			case pending:
				p.setState(StateSuspect)
			case idle >= tw:
				p.mu.Lock()
				p.dwPending = true
				p.mu.Unlock()
				dwr := NewRequest(CmdDeviceWatchdog, AppCommon)
				dwr.Flags = FlagRequest
				dwr.EndToEnd = p.node.nextE2E()
				p.node.addIdentity(dwr)
				p.mu.Lock()
				p.hbh++
				dwr.HopByHop = p.hbh
				p.mu.Unlock()
				_ = p.write(dwr)
			}
		}
		t.Reset(jitter())
	}
}

// onCER handles capabilities exchange as responder.
func (p *Peer) onCER(m *Message) {
	n := p.node
	ans := m.Answer()
	ans.Flags = 0
	host, realm := m.OriginHostValue(), m.OriginRealmValue()
	fail := func(code uint32, msg string) {
		ans.Result(code)
		if code >= 3000 && code < 4000 {
			ans.Flags |= FlagError
		}
		n.addCapabilities(ans, p, nil)
		if msg != "" {
			ans.Add(ErrorMessage.Str(msg))
		}
		_ = p.write(ans)
		p.log.Warn("diameter CER rejected", "origin_host", host, "result", code, "reason", msg)
		time.AfterFunc(200*time.Millisecond, p.close)
	}
	if host == "" || realm == "" {
		fail(ResultMissingAVP, "Origin-Host and Origin-Realm are required")
		return
	}
	pc := p.Config
	if pc == nil {
		pc = n.matchPeerConfig(host)
	}
	if pc == nil && !n.cfg.AllowUnknownPeers {
		fail(ResultUnknownPeer, "peer not configured")
		return
	}
	if p.Transport != "tls" {
		if sec := m.FindAll(InbandSecurityID); len(sec) > 0 {
			ok := false
			for _, s := range sec {
				if s.Uint32() == 0 {
					ok = true
				}
			}
			if !ok {
				fail(ResultNoCommonSecurity, "in-band TLS is not supported; use the TLS listener")
				return
			}
		}
	}
	common := n.commonApps(remoteApps(m), pc)
	if len(common) == 0 {
		fail(ResultNoCommonApplication, "no common application")
		return
	}
	p.applyCapabilities(m, pc, common)
	ans.Result(ResultSuccess)
	n.addCapabilities(ans, p, common)
	if err := p.write(ans); err == nil {
		p.setState(StateOpen)
		p.log.Info("diameter peer connected", "host", host, "realm", realm, "product", p.product, "apps", p.Info().Applications)
	}
}

func (p *Peer) applyCapabilities(m *Message, pc *PeerConfig, common map[uint32]bool) {
	p.mu.Lock()
	p.host, p.realm = m.OriginHostValue(), m.OriginRealmValue()
	p.product = m.Str(ProductName)
	p.vendorID = m.U32(VendorID)
	p.originStateID = m.U32(OriginStateID)
	p.apps = common
	p.Config = pc
	p.openedAt = time.Now()
	p.log = p.node.log.With("peer", p.host, "peer_addr", p.RemoteAddr, "transport", p.Transport)
	p.mu.Unlock()
}

func remoteApps(m *Message) map[uint32]bool {
	apps := map[uint32]bool{}
	for _, a := range m.FindAll(AuthApplicationID) {
		apps[a.Uint32()] = true
	}
	for _, a := range m.FindAll(AcctApplicationID) {
		apps[a.Uint32()] = true
	}
	for _, v := range m.FindAll(VendorSpecificApplicationID) {
		if x := v.Child(AuthApplicationID); x != nil {
			apps[x.Uint32()] = true
		}
		if x := v.Child(AcctApplicationID); x != nil {
			apps[x.Uint32()] = true
		}
	}
	return apps
}

func (p *Peer) onDPR(m *Message) {
	p.mu.Lock()
	p.discCause = int64(m.U32(DisconnectCause))
	p.mu.Unlock()
	ans := m.Answer()
	ans.Flags = 0
	ans.Result(ResultSuccess)
	p.node.addIdentity(ans)
	p.setState(StateClosing)
	_ = p.write(ans)
	p.log.Info("diameter peer requested disconnect", "host", p.Host(), "cause", m.U32(DisconnectCause))
	time.AfterFunc(250*time.Millisecond, p.close)
}

func hostMatches(pattern, host string) bool {
	pattern, host = strings.ToLower(pattern), strings.ToLower(host)
	if strings.HasPrefix(pattern, "*.") {
		return strings.HasSuffix(host, pattern[1:])
	}
	return pattern == "*" || pattern == host
}

func (p *Peer) opened() time.Time { p.mu.Lock(); defer p.mu.Unlock(); return p.openedAt }
