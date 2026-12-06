package diameter

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// AppSpec declares an application supported by the node.
type AppSpec struct {
	ID     uint32
	Vendor uint32 // non-zero for vendor-specific applications
	Acct   bool
}

// Handler serves one inbound request. Returning nil sends no answer.
type Handler func(ctx context.Context, p *Peer, req *Message) *Message

// PeerConfig describes a statically configured peer.
type PeerConfig struct {
	Host      string            `yaml:"host" json:"host"`           // Origin-Host, exact or "*.suffix"
	Realm     string            `yaml:"realm" json:"realm"`         // informational / routing
	Address   string            `yaml:"address" json:"address"`     // host:port to dial when Connect
	Transport string            `yaml:"transport" json:"transport"` // tcp | sctp | tls
	Connect   bool              `yaml:"connect" json:"connect"`
	Apps      []string          `yaml:"applications" json:"applications"` // allowed apps; empty = all
	Members   []string          `yaml:"members" json:"members"`           // CNF member scope ("*" = all)
	Labels    map[string]string `yaml:"labels" json:"labels,omitempty"`
	TLS       *tls.Config       `yaml:"-" json:"-"`
}

// Route maps a destination realm to an ordered list of peer hosts.
type Route struct {
	Realm string   `yaml:"realm" json:"realm"` // exact realm or "*"
	Peers []string `yaml:"peers" json:"peers"`
}

// Hooks receive observability callbacks. All are optional.
type Hooks struct {
	OnMessage   func(inbound bool, p *Peer, m *Message)
	OnRequest   func(p *Peer, req, ans *Message, d time.Duration, inbound bool, err error)
	OnPeerState func(p *Peer)
}

// Config configures a Diameter node.
type Config struct {
	OriginHost        string
	OriginRealm       string
	HostAliases       []string
	HostIPs           []net.IP
	ProductName       string
	VendorID          uint32
	FirmwareRevision  uint32
	WatchdogInterval  time.Duration
	RequestTimeout    time.Duration
	HandlerTimeout    time.Duration
	MaxInflight       int
	AllowUnknownPeers bool
	Peers             []PeerConfig
	Routes            []Route
	// ServesRealm decides whether Destination-Realm values are accepted;
	// nil accepts OriginRealm only.
	ServesRealm func(realm string) bool
	Logger      *slog.Logger
	// DSCP marks every peer connection with this DiffServ code point (0 = unset).
	DSCP int
}

// Node is a Diameter endpoint that serves applications and originates
// requests towards connected peers.
type Node struct {
	cfg      Config
	log      *slog.Logger
	hooks    Hooks
	handlers map[uint64]Handler
	apps     []AppSpec

	mu        sync.RWMutex
	peers     map[*Peer]struct{}
	listeners []net.Listener

	stateID uint32
	e2e     atomic.Uint32
	sid     atomic.Uint64
	sem     chan struct{}
	ocSeq   atomic.Uint64
	closing atomic.Bool
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	dup     *dupCache
}

// NewNode creates a node. Register handlers before calling Listen/Start.
func NewNode(cfg Config) *Node {
	if cfg.WatchdogInterval <= 0 {
		cfg.WatchdogInterval = 30 * time.Second
	}
	if cfg.WatchdogInterval < 6*time.Second {
		cfg.WatchdogInterval = 6 * time.Second // RFC 3539 minimum
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = 5 * time.Second
	}
	if cfg.HandlerTimeout <= 0 {
		cfg.HandlerTimeout = 4 * time.Second
	}
	if cfg.MaxInflight <= 0 {
		cfg.MaxInflight = 4096
	}
	if cfg.ProductName == "" {
		cfg.ProductName = "Hyperion HSS"
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	ctx, cancel := context.WithCancel(context.Background())
	n := &Node{
		cfg:      cfg,
		log:      cfg.Logger.With("component", "diameter"),
		handlers: map[uint64]Handler{},
		peers:    map[*Peer]struct{}{},
		stateID:  uint32(time.Now().Unix()),
		sem:      make(chan struct{}, cfg.MaxInflight),
		ctx:      ctx,
		cancel:   cancel,
		dup:      newDupCache(16384),
	}
	n.e2e.Store(uint32(time.Now().Unix()&0xfff)<<20 | rand.Uint32()&0xfffff)
	return n
}

// SetHooks installs observability hooks.
func (n *Node) SetHooks(h Hooks) { n.hooks = h }

// Identity returns the node's Origin-Host and Origin-Realm.
func (n *Node) Identity() (string, string) { return n.cfg.OriginHost, n.cfg.OriginRealm }

// OriginStateID returns the value advertised in Origin-State-Id.
func (n *Node) OriginStateID() uint32 { return n.stateID }

// Handle registers a handler and declares the application as supported.
func (n *Node) Handle(app AppSpec, cmd uint32, h Handler) {
	n.handlers[uint64(app.ID)<<32|uint64(cmd)] = h
	for _, a := range n.apps {
		if a.ID == app.ID {
			return
		}
	}
	n.apps = append(n.apps, app)
}

// Apps returns the supported applications.
func (n *Node) Apps() []AppSpec { return append([]AppSpec(nil), n.apps...) }

// NewSessionID returns a unique Session-Id per RFC 6733 §8.8.
func (n *Node) NewSessionID() string {
	return fmt.Sprintf("%s;%d;%d", n.cfg.OriginHost, n.stateID, n.sid.Add(1))
}

func (n *Node) nextE2E() uint32 { return n.e2e.Add(1) }

func (n *Node) addIdentity(m *Message) {
	if !m.Has(OriginHost) {
		m.Add(OriginHost.Str(n.cfg.OriginHost))
	}
	if !m.Has(OriginRealm) {
		m.Add(OriginRealm.Str(n.cfg.OriginRealm))
	}
}

// addCapabilities appends the CER/CEA capability AVPs. When common is nil all
// local applications are advertised.
func (n *Node) addCapabilities(m *Message, p *Peer, common map[uint32]bool) {
	n.addIdentity(m)
	ips := n.cfg.HostIPs
	if len(ips) == 0 {
		if ta, ok := p.conn.LocalAddr().(*net.TCPAddr); ok {
			ips = []net.IP{ta.IP}
		} else if host, _, err := net.SplitHostPort(p.conn.LocalAddr().String()); err == nil {
			for _, h := range strings.Split(host, "/") {
				if ip := net.ParseIP(h); ip != nil {
					ips = append(ips, ip)
				}
			}
		}
	}
	if len(ips) == 0 {
		ips = []net.IP{net.IPv4(127, 0, 0, 1)}
	}
	for _, ip := range ips {
		m.Add(HostIPAddress.Addr(ip))
	}
	m.Add(VendorID.U32(n.cfg.VendorID), ProductName.Str(n.cfg.ProductName), OriginStateID.U32(n.stateID))
	vendors := map[uint32]bool{}
	for _, a := range n.apps {
		if a.Vendor != 0 && !vendors[a.Vendor] {
			vendors[a.Vendor] = true
			m.Add(SupportedVendorID.U32(a.Vendor))
		}
	}
	for _, a := range n.apps {
		if common != nil && !common[a.ID] {
			continue
		}
		idDef := AuthApplicationID
		if a.Acct {
			idDef = AcctApplicationID
		}
		if a.Vendor != 0 {
			m.Add(VendorSpecificApplicationID.Group(VendorID.U32(a.Vendor), idDef.U32(a.ID)))
		} else {
			m.Add(idDef.U32(a.ID))
		}
	}
	if n.cfg.FirmwareRevision != 0 {
		m.Add(FirmwareRevision.U32(n.cfg.FirmwareRevision))
	}
}

func (n *Node) commonApps(remote map[uint32]bool, pc *PeerConfig) map[uint32]bool {
	common := map[uint32]bool{}
	for _, a := range n.apps {
		if remote[a.ID] || remote[AppRelay] {
			if pc != nil && len(pc.Apps) > 0 && !appAllowed(pc.Apps, a.ID) {
				continue
			}
			common[a.ID] = true
		}
	}
	return common
}

func appAllowed(list []string, id uint32) bool {
	for _, s := range list {
		if strings.EqualFold(s, AppName(id)) || s == itoa(id) || s == "*" {
			return true
		}
	}
	return false
}

func (n *Node) matchPeerConfig(host string) *PeerConfig {
	for i := range n.cfg.Peers {
		if hostMatches(n.cfg.Peers[i].Host, host) {
			return &n.cfg.Peers[i]
		}
	}
	return nil
}

func (n *Node) servesRealm(r string) bool {
	if strings.EqualFold(r, n.cfg.OriginRealm) {
		return true
	}
	if n.cfg.ServesRealm != nil {
		return n.cfg.ServesRealm(r)
	}
	return false
}

func (n *Node) isLocalHost(h string) bool {
	if strings.EqualFold(h, n.cfg.OriginHost) {
		return true
	}
	for _, a := range n.cfg.HostAliases {
		if strings.EqualFold(h, a) {
			return true
		}
	}
	return false
}

func (n *Node) addPeer(p *Peer) {
	n.mu.Lock()
	n.peers[p] = struct{}{}
	n.mu.Unlock()
}

func (n *Node) removePeer(p *Peer) {
	n.mu.Lock()
	delete(n.peers, p)
	n.mu.Unlock()
}

// handleRequest validates and dispatches one inbound request.
func (n *Node) handleRequest(p *Peer, m *Message, decodeErr error) {
	switch m.Code {
	case CmdCapabilitiesExchange:
		if p.State() == StateWaitCER {
			p.onCER(m)
		} else {
			ans := m.ErrorAnswer(ResultUnableToComply, "capabilities already exchanged")
			n.addIdentity(ans)
			_ = p.write(ans)
		}
		return
	case CmdDeviceWatchdog:
		ans := m.Answer()
		ans.Flags = 0
		ans.Result(ResultSuccess)
		n.addIdentity(ans)
		ans.Add(OriginStateID.U32(n.stateID))
		_ = p.write(ans)
		return
	case CmdDisconnectPeer:
		p.onDPR(m)
		return
	}
	if st := p.State(); st != StateOpen && st != StateSuspect {
		p.log.Warn("diameter request before capabilities exchange; closing", "code", m.Code)
		p.close()
		return
	}
	reject := func(code uint32, msg string, failed ...*AVP) {
		ans := m.ErrorAnswer(code, msg, failed...)
		n.finalize(m, ans)
		_ = p.write(ans)
		if h := n.hooks.OnRequest; h != nil {
			h(p, m, ans, 0, true, nil)
		}
	}
	var aerr *AVPError
	if errors.As(decodeErr, &aerr) {
		reject(aerr.Code, aerr.Msg)
		return
	}
	for _, rr := range m.FindAll(RouteRecord) {
		if n.isLocalHost(rr.String()) {
			reject(ResultLoopDetected, "")
			return
		}
	}
	if dh := m.Str(DestinationHost); dh != "" && !n.isLocalHost(dh) {
		reject(ResultUnableToDeliver, "Destination-Host is not served by this node", DestinationHost.Str(dh))
		return
	}
	if dr := m.Str(DestinationRealm); dr != "" && !n.servesRealm(dr) {
		reject(ResultRealmNotServed, "", DestinationRealm.Str(dr))
		return
	}
	if !p.Supports(m.AppID) {
		reject(ResultApplicationUnsupported, "")
		return
	}
	h := n.handlers[uint64(m.AppID)<<32|uint64(m.Code)]
	if h == nil {
		reject(ResultCommandUnsupported, "")
		return
	}
	origin := m.OriginHostValue()
	if m.Flags&FlagRetransmitted != 0 {
		if cached := n.dup.get(origin, m.EndToEnd); cached != nil {
			cached.HopByHop = m.HopByHop
			_ = p.write(cached)
			return
		}
	}
	select {
	case n.sem <- struct{}{}:
	default:
		reject(ResultTooBusy, "overloaded")
		return
	}
	go func() {
		defer func() { <-n.sem }()
		start := time.Now()
		ctx, cancel := context.WithTimeout(n.ctx, n.cfg.HandlerTimeout)
		defer cancel()
		var ans *Message
		func() {
			defer func() {
				if r := recover(); r != nil {
					n.log.Error("diameter handler panic", "app", AppName(m.AppID), "cmd", m.Code, "panic", r)
					ans = m.ErrorAnswer(ResultUnableToComply, "internal error")
				}
			}()
			ans = h(ctx, p, m)
		}()
		if ans == nil {
			return
		}
		n.finalize(m, ans)
		if err := p.write(ans); err == nil {
			n.dup.put(origin, m.EndToEnd, ans)
		}
		if hk := n.hooks.OnRequest; hk != nil {
			hk(p, m, ans, time.Since(start), true, nil)
		}
	}()
}

// finalize fills identity, echoes Proxy-Info and adds DOIC overload reports.
func (n *Node) finalize(req, ans *Message) {
	ans.HopByHop, ans.EndToEnd = req.HopByHop, req.EndToEnd
	pos := 0
	if len(ans.AVPs) > 0 && ans.AVPs[0].Is(SessionID) {
		pos = 1
	}
	var ins []*AVP
	if !ans.Has(OriginHost) {
		ins = append(ins, OriginHost.Str(n.cfg.OriginHost))
	}
	if !ans.Has(OriginRealm) {
		ins = append(ins, OriginRealm.Str(n.cfg.OriginRealm))
	}
	if len(ins) > 0 {
		ans.AVPs = append(ans.AVPs[:pos], append(ins, ans.AVPs[pos:]...)...)
	}
	for _, pi := range req.FindAll(ProxyInfo) {
		ans.Add(ProxyInfo.Raw(pi.Data))
	}
	if req.Has(OCSupportedFeatures) {
		ans.Add(OCSupportedFeatures.Group(OCFeatureVector.U64(1)))
		load := float64(len(n.sem)) / float64(cap(n.sem))
		if load >= 0.8 {
			reduction := uint32((load - 0.7) * 300)
			if reduction > 100 {
				reduction = 100
			}
			ans.Add(OCOLR.Group(
				OCSequenceNumber.U64(n.ocSeq.Add(1)),
				OCReportType.U32(0),
				OCReductionPercent.U32(reduction),
				OCValidityDuration.U32(10),
			))
		}
	}
}

// Load returns the fraction of request handling capacity in use.
func (n *Node) Load() float64 { return float64(len(n.sem)) / float64(cap(n.sem)) }

// Send originates a request, routing by Destination-Host then Destination-
// Realm, failing over to alternate peers with the T flag set.
func (n *Node) Send(ctx context.Context, m *Message) (*Message, error) {
	n.addIdentity(m)
	if m.EndToEnd == 0 {
		m.EndToEnd = n.nextE2E()
	}
	m.Flags |= FlagRequest
	peers := n.route(m.Str(DestinationHost), m.Str(DestinationRealm), m.AppID)
	if len(peers) == 0 {
		return nil, ErrNoRoute
	}
	var lastErr error
	for i, p := range peers {
		if i > 0 {
			m.Flags |= FlagRetransmitted
		}
		rctx, cancel := context.WithTimeout(ctx, n.cfg.RequestTimeout)
		start := time.Now()
		ans, err := p.roundTrip(rctx, m, false)
		cancel()
		if hk := n.hooks.OnRequest; hk != nil {
			hk(p, m, ans, time.Since(start), false, err)
		}
		if err == nil {
			if c, _, _ := ans.ResultCodes(); (c == ResultUnableToDeliver || c == ResultTooBusy) && i < len(peers)-1 {
				lastErr = fmt.Errorf("diameter: peer %s answered %d", p.Host(), c)
				continue
			}
			return ans, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}

// route returns candidate open peers for a destination.
func (n *Node) route(host, realm string, app uint32) []*Peer {
	n.mu.RLock()
	defer n.mu.RUnlock()
	var out []*Peer
	seen := map[*Peer]bool{}
	add := func(p *Peer) {
		if !seen[p] && p.Open() && p.Supports(app) {
			seen[p] = true
			out = append(out, p)
		}
	}
	byOpened := func(list []*Peer) {
		sort.Slice(list, func(i, j int) bool { return list[i].opened().After(list[j].opened()) })
		for _, p := range list {
			add(p)
		}
	}
	if host != "" {
		var direct []*Peer
		for p := range n.peers {
			if strings.EqualFold(p.Host(), host) {
				direct = append(direct, p)
			}
		}
		byOpened(direct)
	}
	for _, rt := range n.cfg.Routes {
		if rt.Realm != "*" && !strings.EqualFold(rt.Realm, realm) {
			continue
		}
		for _, h := range rt.Peers {
			var cands []*Peer
			for p := range n.peers {
				if hostMatches(h, p.Host()) {
					cands = append(cands, p)
				}
			}
			byOpened(cands)
		}
	}
	if realm != "" {
		var same []*Peer
		for p := range n.peers {
			if strings.EqualFold(p.Realm(), realm) {
				same = append(same, p)
			}
		}
		byOpened(same)
	}
	return out
}

// Peers returns status for connected peers and configured-but-idle peers.
func (n *Node) Peers() []PeerInfo {
	n.mu.RLock()
	var out []PeerInfo
	connected := map[string]bool{}
	for p := range n.peers {
		info := p.Info()
		out = append(out, info)
		connected[strings.ToLower(info.Host)] = true
	}
	n.mu.RUnlock()
	for _, pc := range n.cfg.Peers {
		if strings.Contains(pc.Host, "*") || connected[strings.ToLower(pc.Host)] {
			continue
		}
		out = append(out, PeerInfo{Host: pc.Host, Realm: pc.Realm, Address: pc.Address, Transport: pc.Transport,
			State: StateClosed.String(), Initiator: pc.Connect, Configured: true, Applications: pc.Apps})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

// OpenPeers returns the number of peers in the open state.
func (n *Node) OpenPeers() int {
	n.mu.RLock()
	defer n.mu.RUnlock()
	c := 0
	for p := range n.peers {
		if p.Open() {
			c++
		}
	}
	return c
}

// Disconnect sends DPR to and closes every connection to host.
func (n *Node) Disconnect(host string, cause uint32) int {
	n.mu.RLock()
	var list []*Peer
	for p := range n.peers {
		if strings.EqualFold(p.Host(), host) {
			list = append(list, p)
		}
	}
	n.mu.RUnlock()
	for _, p := range list {
		n.sendDPR(p, cause)
	}
	return len(list)
}

func (n *Node) sendDPR(p *Peer, cause uint32) {
	if p.Open() {
		dpr := NewRequest(CmdDisconnectPeer, AppCommon)
		dpr.Flags = FlagRequest
		dpr.EndToEnd = n.nextE2E()
		n.addIdentity(dpr)
		dpr.Add(DisconnectCause.U32(cause))
		p.setState(StateClosing)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, _ = p.roundTrip(ctx, dpr, true)
		cancel()
	}
	p.close()
}

// Listen starts accepting connections. transport is tcp, sctp or tls.
func (n *Node) Listen(transport, addr string, tlsConf *tls.Config) (net.Addr, error) {
	var ln net.Listener
	var err error
	switch transport {
	case "tcp", "":
		transport = "tcp"
		ln, err = net.Listen("tcp", addr)
	case "tls":
		if tlsConf == nil {
			return nil, errors.New("diameter: tls listener requires a TLS configuration")
		}
		ln, err = tls.Listen("tcp", addr, tlsConf)
	case "sctp":
		ln, err = listenSCTP(addr)
	default:
		return nil, fmt.Errorf("diameter: unknown transport %q", transport)
	}
	if err != nil {
		return nil, err
	}
	n.mu.Lock()
	n.listeners = append(n.listeners, ln)
	n.mu.Unlock()
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				if n.closing.Load() || errors.Is(err, net.ErrClosed) {
					return
				}
				n.log.Warn("diameter accept failed", "err", err)
				time.Sleep(100 * time.Millisecond)
				continue
			}
			n.wg.Add(1)
			go func() {
				defer n.wg.Done()
				n.serveConn(conn, transport, nil, false)
			}()
		}
	}()
	n.log.Info("diameter listening", "transport", transport, "address", ln.Addr().String())
	return ln.Addr(), nil
}

// Start dials every peer configured with connect: true and keeps the
// connections up with exponential back-off.
func (n *Node) Start() {
	for i := range n.cfg.Peers {
		pc := &n.cfg.Peers[i]
		if !pc.Connect || pc.Address == "" {
			continue
		}
		n.wg.Add(1)
		go func() {
			defer n.wg.Done()
			n.maintain(pc)
		}()
	}
}

func (n *Node) maintain(pc *PeerConfig) {
	backoff := time.Second
	for !n.closing.Load() {
		conn, err := dialPeer(n.ctx, pc)
		if err != nil {
			n.log.Debug("diameter dial failed", "peer", pc.Host, "address", pc.Address, "err", err)
		} else {
			start := time.Now()
			p := n.serveConn(conn, pc.Transport, pc, true)
			if time.Since(start) > 30*time.Second {
				backoff = time.Second
			}
			if p != nil {
				p.mu.Lock()
				cause := p.discCause
				p.mu.Unlock()
				if cause == int64(DisconnectDoNotWantToTalkToYou) {
					backoff = 5 * time.Minute
				}
			}
		}
		select {
		case <-n.ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff < 30*time.Second {
			backoff *= 2
		}
	}
}

func dialPeer(ctx context.Context, pc *PeerConfig) (net.Conn, error) {
	dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	switch pc.Transport {
	case "sctp":
		return dialSCTP(pc.Address)
	case "tls":
		d := &tls.Dialer{Config: pc.TLS}
		return d.DialContext(dctx, "tcp", pc.Address)
	default:
		var d net.Dialer
		return d.DialContext(dctx, "tcp", pc.Address)
	}
}

// serveConn runs one connection to completion and returns its peer.
func (n *Node) serveConn(conn net.Conn, transport string, pc *PeerConfig, initiator bool) *Peer {
	if n.closing.Load() {
		_ = conn.Close()
		return nil
	}
	if n.cfg.DSCP > 0 {
		if err := SetDSCP(conn, n.cfg.DSCP); err != nil {
			n.log.Debug("diameter DSCP marking failed", "err", err)
		}
	}
	p := newPeer(n, conn, transport, initiator, pc)
	n.addPeer(p)
	go p.readLoop()
	if initiator {
		p.setState(StateWaitCEA)
		cer := NewRequest(CmdCapabilitiesExchange, AppCommon)
		cer.Flags = FlagRequest
		cer.EndToEnd = n.nextE2E()
		n.addCapabilities(cer, p, nil)
		ctx, cancel := context.WithTimeout(n.ctx, 10*time.Second)
		cea, err := p.roundTrip(ctx, cer, true)
		cancel()
		if err != nil || !cea.Succeeded() {
			code := uint32(0)
			if cea != nil {
				code, _, _ = cea.ResultCodes()
			}
			n.log.Warn("diameter capabilities exchange failed", "peer", pc.Host, "err", err, "result", code)
			p.close()
			<-p.done
			return p
		}
		common := n.commonApps(remoteApps(cea), pc)
		p.applyCapabilities(cea, pc, common)
		p.setState(StateOpen)
		p.log.Info("diameter peer connected", "host", p.Host(), "realm", p.Realm(), "initiator", true)
	} else {
		p.setState(StateWaitCER)
		time.AfterFunc(10*time.Second, func() {
			if p.State() == StateWaitCER {
				p.log.Warn("diameter CER timeout")
				p.close()
			}
		})
	}
	p.watchdog()
	return p
}

// Close stops listeners, sends DPR to all peers and waits for connections to
// drain or ctx to expire.
func (n *Node) Close(ctx context.Context) {
	if n.closing.Swap(true) {
		return
	}
	n.mu.Lock()
	for _, ln := range n.listeners {
		_ = ln.Close()
	}
	var peers []*Peer
	for p := range n.peers {
		peers = append(peers, p)
	}
	n.mu.Unlock()
	var wg sync.WaitGroup
	for _, p := range peers {
		wg.Add(1)
		go func() { defer wg.Done(); n.sendDPR(p, DisconnectRebooting) }()
	}
	wg.Wait()
	n.cancel()
	done := make(chan struct{})
	go func() { n.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// dupCache remembers recent answers so retransmitted requests (T flag) get
// the original answer instead of being processed twice (RFC 6733 §5.5.4).
type dupCache struct {
	mu   sync.Mutex
	m    map[dupKey]*Message
	ring []dupKey
	pos  int
}

type dupKey struct {
	host string
	e2e  uint32
}

func newDupCache(size int) *dupCache {
	return &dupCache{m: make(map[dupKey]*Message, size), ring: make([]dupKey, size)}
}

func (c *dupCache) put(host string, e2e uint32, ans *Message) {
	c.mu.Lock()
	defer c.mu.Unlock()
	k := dupKey{host, e2e}
	old := c.ring[c.pos]
	if old.host != "" {
		delete(c.m, old)
	}
	c.ring[c.pos] = k
	c.pos = (c.pos + 1) % len(c.ring)
	c.m[k] = ans
}

func (c *dupCache) get(host string, e2e uint32) *Message {
	c.mu.Lock()
	defer c.mu.Unlock()
	if a := c.m[dupKey{host, e2e}]; a != nil {
		return a.Clone()
	}
	return nil
}
