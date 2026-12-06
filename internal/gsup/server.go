package gsup

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/config"
	"lodestarnetworks.co.uk/hyperion/internal/core"
	"lodestarnetworks.co.uk/hyperion/internal/federation"
	"lodestarnetworks.co.uk/hyperion/internal/model"
	"lodestarnetworks.co.uk/hyperion/internal/store"
)

// Server is the GSUP (HLR) endpoint.
type Server struct {
	c     *core.Core
	cfg   config.GSUP
	log   *slog.Logger
	allow []*net.IPNet

	mu    sync.Mutex
	conns map[*Conn]struct{}
	ln    net.Listener
	done  atomic.Bool
	stop  chan struct{}
	ping  time.Duration

	ussdMu sync.Mutex
	ussd   map[string]*ussdSession
	smsMu  sync.Mutex
	sms    map[string]smsTxn
	http   *http.Client
}

// Conn is one IPA connection from an MSC/VLR or SGSN.
type Conn struct {
	s      *Server
	nc     net.Conn
	name   atomic.Value
	since  time.Time
	wmu    sync.Mutex
	mu     sync.Mutex
	wait   map[string]chan *Message
	rx, tx atomic.Uint64
}

// New creates a GSUP server.
func New(c *core.Core, cfg config.GSUP) *Server {
	if cfg.UnitName == "" {
		cfg.UnitName = "HLR-HYPERION"
	}
	if cfg.MaxVectors <= 0 || cfg.MaxVectors > 5 {
		cfg.MaxVectors = 5
	}
	s := &Server{c: c, cfg: cfg, log: c.Log.With("component", "gsup"), conns: map[*Conn]struct{}{}, ping: 20 * time.Second,
		stop: make(chan struct{}), ussd: map[string]*ussdSession{}, sms: map[string]smsTxn{},
		http: &http.Client{Timeout: 15 * time.Second}}
	for _, src := range cfg.AllowedSources {
		if !strings.Contains(src, "/") {
			if strings.Contains(src, ":") {
				src += "/128"
			} else {
				src += "/32"
			}
		}
		if _, n, err := net.ParseCIDR(src); err == nil {
			s.allow = append(s.allow, n)
		}
	}
	c.GSUP = s
	return s
}

// Listen starts accepting IPA connections.
func (s *Server) Listen(addr string) (net.Addr, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	s.ln = ln
	go s.reapUSSD(s.stop)
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				if s.done.Load() || errors.Is(err, net.ErrClosed) {
					return
				}
				time.Sleep(100 * time.Millisecond)
				continue
			}
			go s.serve(nc)
		}
	}()
	s.log.Info("GSUP listening", "address", ln.Addr().String())
	return ln.Addr(), nil
}

// Close stops the listener and drops connections.
func (s *Server) Close() {
	if s.done.Swap(true) {
		return
	}
	close(s.stop)
	if s.ln != nil {
		_ = s.ln.Close()
	}
	s.mu.Lock()
	for c := range s.conns {
		_ = c.nc.Close()
	}
	s.mu.Unlock()
}

// PeerInfo describes a connected GSUP client.
type PeerInfo struct {
	Name       string    `json:"name"`
	Address    string    `json:"address"`
	Since      time.Time `json:"since"`
	RxMessages uint64    `json:"rx_messages"`
	TxMessages uint64    `json:"tx_messages"`
}

// Peers lists connected clients.
func (s *Server) Peers() []PeerInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []PeerInfo{}
	for c := range s.conns {
		out = append(out, PeerInfo{Name: c.Name(), Address: c.nc.RemoteAddr().String(), Since: c.since, RxMessages: c.rx.Load(), TxMessages: c.tx.Load()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Name returns the client's IPA unit name (or its address before ID_RESP).
func (c *Conn) Name() string {
	if v, ok := c.name.Load().(string); ok && v != "" {
		return v
	}
	return c.nc.RemoteAddr().String()
}

func (s *Server) allowed(addr net.Addr) bool {
	if len(s.allow) == 0 {
		return true
	}
	ta, ok := addr.(*net.TCPAddr)
	return ok && slices.ContainsFunc(s.allow, func(n *net.IPNet) bool { return n.Contains(ta.IP) })
}

func (s *Server) serve(nc net.Conn) {
	if !s.allowed(nc.RemoteAddr()) {
		s.log.Warn("GSUP connection refused by source allow-list", "remote", nc.RemoteAddr().String())
		_ = nc.Close()
		return
	}
	setDSCP(nc, s.cfg.DSCP)
	c := &Conn{s: s, nc: nc, since: time.Now().UTC(), wait: map[string]chan *Message{}}
	s.mu.Lock()
	s.conns[c] = struct{}{}
	s.mu.Unlock()
	done := make(chan struct{})
	defer func() {
		close(done)
		s.mu.Lock()
		delete(s.conns, c)
		s.mu.Unlock()
		_ = nc.Close()
		s.log.Info("GSUP client disconnected", "unit", c.Name())
	}()
	var lastRx atomic.Int64
	lastRx.Store(time.Now().UnixNano())
	go s.keepalive(c, &lastRx, done)
	// Ask for the IPA serial number (osmo-hlr routes by it, it carries the
	// configured ipa-name) and the unit name.
	_ = c.write(ipaProtoCCM, []byte{ccmIDGet, 0x01, idTagSerial, 0x01, idTagUnitName})
	identified := false
	for {
		proto, payload, err := readFrame(nc)
		if err != nil {
			return
		}
		lastRx.Store(time.Now().UnixNano())
		c.rx.Add(1)
		switch {
		case proto == ipaProtoCCM && len(payload) > 0:
			switch payload[0] {
			case ccmPing:
				_ = c.write(ipaProtoCCM, []byte{ccmPong})
			case ccmIDResp:
				ids := parseIDResp(payload[1:])
				name := ids[idTagSerial]
				if name == "" {
					name = ids[idTagUnitName]
				}
				if len(s.cfg.AllowedUnits) > 0 && !slices.Contains(s.cfg.AllowedUnits, name) && !slices.Contains(s.cfg.AllowedUnits, ids[idTagUnitName]) {
					s.log.Warn("GSUP unit not allow-listed", "unit", name, "remote", nc.RemoteAddr().String())
					return
				}
				if name != "" {
					c.name.Store(name)
				}
				identified = true
				_ = c.write(ipaProtoCCM, []byte{ccmIDAck})
				s.log.Info("GSUP client connected", "unit", c.Name(), "unit_name", ids[idTagUnitName], "remote", nc.RemoteAddr().String())
			case ccmIDGet:
				v := append([]byte(s.cfg.UnitName), 0)
				_ = c.write(ipaProtoCCM, append([]byte{ccmIDResp, 0, byte(len(v) + 1), idTagUnitName}, v...))
			}
		case proto == ipaProtoOsmo && len(payload) > 1 && payload[0] == ipaExtGSUP:
			m, err := Decode(payload[1:])
			if err != nil {
				s.log.Warn("malformed GSUP message", "unit", c.Name(), "err", err)
				continue
			}
			if s.c.Trace != nil {
				s.c.Trace.RecordEntry(true, traceEntry(c.Name(), m))
			}
			if !identified && len(s.cfg.AllowedUnits) > 0 {
				s.log.Warn("GSUP message before IPA identification dropped", "remote", nc.RemoteAddr().String(), "type", MsgName(m.Type))
				continue
			}
			// Messages naming another client are routed to it (inter-MSC
			// handover, SMS and USSD towards external entities), as osmo-hlr does.
			if dn := ieString(m.Get(IEDestName)); dn != "" && dn != s.cfg.UnitName {
				go s.route(c, m, dn)
				continue
			}
			switch {
			case m.Type == MsgProcSSRes || m.Type == MsgProcSSErr:
				go s.handle(c, m)
			case !IsRequest(m.Type) && m.Type >= MsgMOForwardSMReq && m.Type <= MsgReadyForSMRes:
				go s.smsResult(context.Background(), c, m)
			case !IsRequest(m.Type): // result or error for an HLR-initiated request
				c.deliver(m)
			default:
				go s.handle(c, m)
			}
		}
	}
}

// keepalive pings an idle client and drops it after three silent intervals.
func (s *Server) keepalive(c *Conn, lastRx *atomic.Int64, done <-chan struct{}) {
	t := time.NewTicker(s.ping)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
		}
		idle := time.Since(time.Unix(0, lastRx.Load()))
		if idle > 3*s.ping {
			s.log.Warn("GSUP client stopped answering keepalives", "unit", c.Name(), "idle", idle.Round(time.Second).String())
			_ = c.nc.Close()
			return
		}
		if idle >= s.ping {
			_ = c.write(ipaProtoCCM, []byte{ccmPing})
		}
	}
}

func (c *Conn) write(proto byte, payload []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_ = c.nc.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := c.nc.Write(frame(proto, payload))
	if err == nil {
		c.tx.Add(1)
	}
	return err
}

func (c *Conn) send(m *Message) error {
	b, err := m.Encode()
	if err != nil {
		return err
	}
	if c.s.c.Trace != nil {
		c.s.c.Trace.RecordEntry(false, traceEntry(c.Name(), m))
	}
	return c.write(ipaProtoOsmo, append([]byte{ipaExtGSUP}, b...))
}

func waitKey(imsi string, base byte) string { return fmt.Sprintf("%s/%d", imsi, base) }

func (c *Conn) deliver(m *Message) {
	key := waitKey(DecodeBCD(m.Get(IEIMSI)), m.Type&^0x03)
	c.mu.Lock()
	ch := c.wait[key]
	delete(c.wait, key)
	c.mu.Unlock()
	if ch != nil {
		ch <- m
	}
}

// request sends an HLR-initiated request and waits for its result or error.
func (c *Conn) request(ctx context.Context, m *Message, imsi string) (*Message, error) {
	ch := make(chan *Message, 1)
	key := waitKey(imsi, m.Type)
	c.mu.Lock()
	c.wait[key] = ch
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.wait, key)
		c.mu.Unlock()
	}()
	if err := c.send(m); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	select {
	case r := <-ch:
		if r.Type == m.Type+1 {
			cause := r.Get(IECause)
			if len(cause) > 0 {
				return r, fmt.Errorf("gsup: peer answered error cause 0x%02x", cause[0])
			}
			return r, errors.New("gsup: peer answered error")
		}
		return r, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("gsup: no answer from %s", c.Name())
	}
}

// reply builds a response mirroring routing IEs of the request.
func (s *Server) reply(req *Message, typ byte, ies ...IE) *Message {
	m := &Message{Type: typ}
	if v := req.Get(IEIMSI); v != nil {
		m.Add(IEIMSI, v)
	}
	m.IEs = append(m.IEs, ies...)
	if v := req.Get(IESessionID); v != nil {
		m.Add(IESessionID, v)
	}
	if v := req.Get(IEMessageClass); v != nil {
		m.Add(IEMessageClass, v)
	}
	if v := req.Get(IESourceName); v != nil {
		m.Add(IESourceName, nameIE(s.cfg.UnitName))
		m.Add(IEDestName, v)
	}
	return m
}

func (s *Server) fail(c *Conn, req *Message, cause byte) {
	_ = c.send(s.reply(req, req.Type+1, IE{IECause, []byte{cause}}))
}

func domainOf(m *Message) byte {
	if v := m.Get(IECNDomain); len(v) == 1 && v[0] == DomainCS {
		return DomainCS
	}
	return DomainPS
}

func (s *Server) peerConfig(name string) *config.GSUPPeer {
	for i := range s.cfg.Peers {
		if s.cfg.Peers[i].Unit == name {
			return &s.cfg.Peers[i]
		}
	}
	return nil
}

func (s *Server) handle(c *Conn, m *Message) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	switch m.Type {
	case MsgSendAuthInfoReq:
		s.sendAuthInfo(ctx, c, m)
	case MsgUpdateLocationReq:
		s.updateLocation(ctx, c, m)
	case MsgPurgeMSReq:
		s.purge(ctx, c, m)
	case MsgCheckIMEIReq:
		s.checkIMEI(ctx, c, m)
	case MsgAuthFailReport:
		imsi := DecodeBCD(m.Get(IEIMSI))
		s.log.Info("authentication failure reported by VLR/SGSN", "unit", c.Name(), "imsi", imsi)
		s.c.Emit(ctx, model.Event{Type: "auth.failure", IMSI: imsi, Interface: "GSUP", Node: c.Name(), Result: "reported by VLR/SGSN"})
	case MsgProcSSReq, MsgProcSSRes, MsgProcSSErr:
		s.procSS(ctx, c, m)
	case MsgMOForwardSMReq:
		s.moForwardSM(ctx, c, m)
	case MsgMTForwardSMReq:
		s.mtForwardSM(ctx, c, m)
	case MsgReadyForSMReq:
		s.readyForSM(ctx, c, m)
	case MsgEPrepareHandoverReq, MsgEPrepareSubsequentReq, MsgESendEndSignalReq, MsgEProcessAccessSignReq, MsgEForwardAccessSignReq:
		s.routingError(c, m) // E messages must name their destination MSC
	default:
		s.fail(c, m, CauseMsgTypeNotImpl)
	}
	s.c.Metrics.Series.Add("gsup", 1)
}

// subscriber resolves the IMSI and enforces member scope and permissions.
func (s *Server) subscriber(ctx context.Context, c *Conn, m *Message) (*model.Subscriber, *model.Member, byte) {
	imsi := DecodeBCD(m.Get(IEIMSI))
	sub, mem, err := s.c.LoadOrProvision(ctx, imsi, "GSUP")
	if err != nil {
		return nil, nil, CauseIMSIUnknown
	}
	if pc := s.peerConfig(c.Name()); pc != nil && len(pc.Members) > 0 && !slices.Contains(pc.Members, "*") && !slices.Contains(pc.Members, mem.ID) {
		return nil, nil, CauseIMSIUnknown
	}
	if !mem.Services.Legacy {
		if domainOf(m) == DomainCS {
			return nil, nil, CausePLMNNotAllowed
		}
		return nil, nil, CauseGPRSNotAllowed
	}
	return sub, mem, 0
}

func (s *Server) sendAuthInfo(ctx context.Context, c *Conn, m *Message) {
	sub, _, cause := s.subscriber(ctx, c, m)
	if cause != 0 {
		s.fail(c, m, cause)
		return
	}
	if auts, randV := m.Get(IEAUTS), m.Get(IERAND); len(auts) == 14 && len(randV) == 16 {
		if err := s.c.Resync(ctx, sub, randV, auts); err != nil {
			s.fail(c, m, CauseMACFail)
			return
		}
	}
	n := s.cfg.MaxVectors
	if v := m.Get(IENumVectorsReq); len(v) == 1 && v[0] > 0 && int(v[0]) < n {
		n = int(v[0])
	}
	avs, err := s.c.GenerateVectors(ctx, sub, n, core.VecUTRAN, core.VectorOpts{OriginHost: "gsup:" + c.Name()})
	if err != nil {
		s.fail(c, m, CauseNetFail)
		return
	}
	var ies []IE
	for _, av := range avs {
		ies = append(ies, IE{IEAuthTuple, EncodeIEs(IE{IERAND, av.RAND}, IE{IESRES, av.SRES}, IE{IEKc, av.Kc},
			IE{IEIK, av.IK}, IE{IECK, av.CK}, IE{IEAUTN, av.AUTN}, IE{IERES, av.XRES})})
	}
	_ = c.send(s.reply(m, MsgSendAuthInfoRes, ies...))
}

func pdpType(t string) []byte {
	switch t {
	case "ipv6":
		return []byte{0xf1, 0x57}
	case "ipv4v6", "ipv4_or_ipv6":
		return []byte{0xf1, 0x8d}
	}
	return []byte{0xf1, 0x21}
}

// insertData builds InsertSubscriberData for the domain.
func (s *Server) insertData(ctx context.Context, sub *model.Subscriber, domain byte) *Message {
	m := &Message{Type: MsgInsertDataReq}
	m.Add(IEIMSI, EncodeBCD(sub.IMSI))
	if sub.MSISDN != "" {
		m.Add(IEMSISDN, EncodeLVBCD(sub.MSISDN))
	}
	m.Add(IECNDomain, []byte{domain})
	if domain == DomainPS {
		m.Add(IEPDPInfoCompl, nil)
		for _, id := range sub.EPS.APNs {
			p, err := store.Get[model.APNProfile](ctx, s.c.Store, id)
			if err != nil || p.PDNType == "non_ip" || p.PDNType == "ethernet" {
				continue
			}
			info := []IE{{IEPDPContextID, []byte{byte(p.ContextID)}}, {IEPDPType, pdpType(p.PDNType)}, {IEAPN, EncodeAPN(p.APN)}}
			if q, err := hex.DecodeString(p.QoSSubscribed); err == nil && len(q) > 0 {
				info = append(info, IE{IEPDPQoS, q})
			}
			if cc, err := hex.DecodeString(p.ChargingCharacteristics); err == nil && len(cc) == 2 {
				info = append(info, IE{IEChargingChar, cc})
			}
			m.Add(IEPDPInfo, EncodeIEs(info...))
		}
	}
	return m
}

func (s *Server) updateLocation(ctx context.Context, c *Conn, m *Message) {
	sub, mem, cause := s.subscriber(ctx, c, m)
	if cause != 0 {
		s.fail(c, m, cause)
		return
	}
	domain := domainOf(m)
	if domain == DomainCS && sub.EPS.NetworkAccessMode != "packet_and_circuit" {
		s.fail(c, m, CausePLMNNotAllowed)
		return
	}
	if domain == DomainPS && !sub.EPS.Enabled {
		s.fail(c, m, CauseGPRSNotAllowed)
		return
	}
	if pc := s.peerConfig(c.Name()); pc != nil && pc.PLMN != "" {
		if dec := s.c.Policy.CheckAccess(ctx, sub, mem, pc.PLMN, federation.ServiceLegacy); !dec.Allowed {
			s.log.Info("GSUP location update refused by federation policy", "imsi", sub.IMSI, "unit", c.Name(), "reason", dec.Reason)
			s.fail(c, m, CauseRoamingNotAllowed)
			return
		}
	}
	st, _ := s.c.Store.EPSState(ctx, sub.IMSI)
	prev := ""
	if st != nil {
		prev = st.VLRName
		if domain == DomainPS {
			prev = st.GSUPSGSN
		}
	}
	if _, err := c.request(ctx, s.insertData(ctx, sub, domain), sub.IMSI); err != nil {
		s.log.Warn("InsertSubscriberData failed", "imsi", sub.IMSI, "unit", c.Name(), "err", err)
		s.fail(c, m, CauseNetFail)
		return
	}
	now := time.Now().UTC()
	s.c.UpdateEPSState(ctx, sub, func(st *model.EPSState) {
		if domain == DomainCS {
			st.VLRName, st.VLRUpdatedAt = c.Name(), &now
		} else {
			st.GSUPSGSN, st.GSUPSGSNUpdatedAt = c.Name(), &now
		}
	})
	_ = c.send(s.reply(m, MsgUpdateLocationRes))
	if prev != "" && prev != c.Name() {
		go s.cancelAt(prev, sub.IMSI, domain, 0)
	}
	if st != nil && (st.MNRF || len(st.MWD) > 0) {
		go s.alertAll(sub.IMSI, 1, false)
	}
	dom := "PS"
	if domain == DomainCS {
		dom = "CS"
	}
	s.c.Emit(ctx, model.Event{Type: "location.update", IMSI: sub.IMSI, MemberID: mem.ID, Interface: "GSUP", Node: c.Name(),
		Data: map[string]any{"domain": dom, "previous": prev}})
}

// route forwards a message to the client it names.
func (s *Server) route(c *Conn, m *Message, dest string) {
	if sn := ieString(m.Get(IESourceName)); sn != "" && sn != c.Name() {
		s.log.Warn("GSUP source name does not match the connection", "unit", c.Name(), "source", sn, "type", MsgName(m.Type))
		s.routingError(c, m)
		return
	}
	to := s.conn(dest)
	if to == nil {
		s.log.Info("GSUP destination not connected", "from", c.Name(), "destination", dest, "type", MsgName(m.Type))
		s.routingError(c, m)
		return
	}
	if err := s.relay(c.Name(), to, m, 0); err != nil {
		s.routingError(c, m)
		return
	}
	s.c.Metrics.Series.Add("gsup", 1)
}

// routingError tells the sender a request could not be delivered: an SMS
// error for short messages, E Routing Error otherwise. Unroutable results
// are dropped.
func (s *Server) routingError(c *Conn, m *Message) {
	isE := m.Type >= MsgEPrepareHandoverReq && m.Type <= MsgEAbort
	if !IsRequest(m.Type) && !isE {
		return
	}
	if m.Type >= MsgMOForwardSMReq && m.Type <= MsgReadyForSMRes {
		s.smsError(c, m, RPNetworkOutOfOrder)
		return
	}
	r := &Message{Type: MsgERoutingError}
	r.Add(IEIMSI, m.Get(IEIMSI))
	for _, t := range []byte{IESessionID, IESessionState} {
		if v := m.Get(t); v != nil {
			r.Add(t, v)
		}
	}
	class := m.Get(IEMessageClass)
	if class == nil {
		class = []byte{ClassInterMSC}
	}
	r.Add(IEMessageClass, class).Add(IESourceName, nameIE(s.cfg.UnitName)).Add(IEDestName, nameIE(c.Name()))
	_ = c.send(r)
}

func (s *Server) purge(ctx context.Context, c *Conn, m *Message) {
	imsi := DecodeBCD(m.Get(IEIMSI))
	sub, err := s.c.Store.Subscriber(ctx, imsi)
	if err != nil {
		s.fail(c, m, CauseIMSIUnknown)
		return
	}
	domain := domainOf(m)
	s.c.UpdateEPSState(ctx, sub, func(st *model.EPSState) {
		if domain == DomainCS && st.VLRName == c.Name() {
			st.VLRName = ""
		}
		if domain == DomainPS && st.GSUPSGSN == c.Name() {
			st.GSUPSGSN = ""
		}
	})
	_ = c.send(s.reply(m, MsgPurgeMSRes))
}

func (s *Server) checkIMEI(ctx context.Context, c *Conn, m *Message) {
	imsi := DecodeBCD(m.Get(IEIMSI))
	imei := DecodeLVBCD(m.Get(IEIMEI))
	if imei == "" {
		s.fail(c, m, CauseProtoErrUnspec)
		return
	}
	member := ""
	if mem := s.c.Policy.MemberForIMSI(ctx, imsi); mem != nil {
		member = mem.ID
	}
	status := s.c.EquipmentStatus(ctx, member, imei, imsi)
	s.c.SeenIMEI(ctx, imsi, imei, "", "gsup", status)
	if sub, err := s.c.Store.Subscriber(ctx, imsi); err == nil {
		s.c.UpdateEPSState(ctx, sub, func(st *model.EPSState) { st.IMEI = imei })
	}
	result := byte(0) // ACK (libosmocore's enum is offset by one; 0 is ACK on the wire)
	if status == "blacklisted" {
		result = 1 // NACK
	}
	_ = c.send(s.reply(m, MsgCheckIMEIRes, IE{IEIMEIResult, []byte{result}}))
}

func (s *Server) conn(name string) *Conn {
	s.mu.Lock()
	defer s.mu.Unlock()
	for c := range s.conns {
		if c.Name() == name {
			return c
		}
	}
	return nil
}

// cancelAt sends LocationCancel (type 0 update, 1 withdraw) to a VLR/SGSN.
func (s *Server) cancelAt(name, imsi string, domain, ctype byte) error {
	c := s.conn(name)
	if c == nil {
		return fmt.Errorf("gsup: %s is not connected", name)
	}
	m := (&Message{Type: MsgLocationCancelReq}).Add(IEIMSI, EncodeBCD(imsi)).Add(IECNDomain, []byte{domain}).Add(IECancelType, []byte{ctype})
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	_, err := c.request(ctx, m, imsi)
	if err != nil {
		s.log.Warn("GSUP LocationCancel failed", "unit", name, "imsi", imsi, "err", err)
	}
	return err
}

// ErrNotRegistered reports that no MSC/VLR or SGSN holds a registration.
var ErrNotRegistered = errors.New("gsup: subscriber is not registered in 2G/3G")

// PushSubscriberData re-sends InsertSubscriberData to the serving VLR and
// SGSN after a provisioning change, and cancels a registration the
// subscription no longer allows.
func (s *Server) PushSubscriberData(ctx context.Context, imsi string) error {
	sub, err := s.c.Store.Subscriber(ctx, imsi)
	if err != nil {
		return err
	}
	st, err := s.c.Store.EPSState(ctx, imsi)
	if err != nil {
		return err
	}
	if st == nil || st.VLRName == "" && st.GSUPSGSN == "" {
		return ErrNotRegistered
	}
	var firstErr error
	note := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if st.VLRName != "" {
		if sub.EPS.NetworkAccessMode != "packet_and_circuit" || sub.Status == "suspended" {
			note(s.cancelAt(st.VLRName, imsi, DomainCS, 1))
			s.c.UpdateEPSState(ctx, sub, func(e *model.EPSState) { e.VLRName = "" })
		} else if c := s.conn(st.VLRName); c != nil {
			_, err := c.request(ctx, s.insertData(ctx, sub, DomainCS), imsi)
			note(err)
		} else {
			note(fmt.Errorf("gsup: %s is not connected", st.VLRName))
		}
	}
	if st.GSUPSGSN != "" {
		if !sub.EPS.Enabled || sub.Status == "suspended" {
			note(s.cancelAt(st.GSUPSGSN, imsi, DomainPS, 1))
			s.c.UpdateEPSState(ctx, sub, func(e *model.EPSState) { e.GSUPSGSN = "" })
		} else if c := s.conn(st.GSUPSGSN); c != nil {
			_, err := c.request(ctx, s.insertData(ctx, sub, DomainPS), imsi)
			note(err)
		} else {
			note(fmt.Errorf("gsup: %s is not connected", st.GSUPSGSN))
		}
	}
	return firstErr
}

// Withdraw cancels 2G/3G registrations with cancel type "withdraw".
func (s *Server) Withdraw(ctx context.Context, imsi string) error {
	sub, err := s.c.Store.Subscriber(ctx, imsi)
	if err != nil {
		return err
	}
	st, _ := s.c.Store.EPSState(ctx, imsi)
	if st == nil || st.VLRName == "" && st.GSUPSGSN == "" {
		return ErrNotRegistered
	}
	var firstErr error
	if st.VLRName != "" {
		firstErr = s.cancelAt(st.VLRName, imsi, DomainCS, 1)
	}
	if st.GSUPSGSN != "" {
		if err := s.cancelAt(st.GSUPSGSN, imsi, DomainPS, 1); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	s.c.UpdateEPSState(ctx, sub, func(st *model.EPSState) { st.VLRName, st.GSUPSGSN = "", "" })
	return firstErr
}
