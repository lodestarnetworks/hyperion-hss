package gsup

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/model"
)

// SM-RP-DA / SM-RP-OA identity types.
const (
	ODAIMSI   = 0x01
	ODAMSISDN = 0x02
	ODASMSC   = 0x03
	ODANull   = 0xff
)

// SM-RP-Cause values (TS 24.011 §8.2.5.4).
const (
	RPUnassignedNumber       = 1
	RPBarred                 = 10
	RPTransferRejected       = 21
	RPDestinationOutOfOrder  = 27
	RPUnidentifiedSubscriber = 28
	RPUnknownSubscriber      = 30
	RPNetworkOutOfOrder      = 38
	RPFacilityNotSubscribed  = 50
	RPProtocolError          = 111
)

// gsupHostPrefix marks message waiting data held for an SMSC reached over
// GSUP rather than an SMS-GMSC on S6c.
const gsupHostPrefix = "gsup:"

// DecodeODA splits an SM-RP-DA/OA IE into its type and digits.
func DecodeODA(b []byte) (byte, string) {
	if len(b) == 0 {
		return 0, ""
	}
	switch b[0] {
	case ODAIMSI:
		return ODAIMSI, DecodeBCD(b[1:])
	case ODAMSISDN, ODASMSC:
		if len(b) >= 2 {
			return b[0], DecodeBCD(b[2:])
		}
	}
	return b[0], ""
}

// EncodeODA encodes an SM-RP-DA/OA IE (international ISDN numbers).
func EncodeODA(typ byte, digits string) []byte {
	switch typ {
	case ODAIMSI:
		return append([]byte{ODAIMSI}, EncodeBCD(digits)...)
	case ODAMSISDN, ODASMSC:
		return append([]byte{typ, 0x91}, EncodeBCD(digits)...)
	}
	return []byte{typ}
}

func nameIE(n string) []byte   { return append([]byte(n), 0) }
func ieString(v []byte) string { return strings.TrimRight(string(v), "\x00") }

// smsKey identifies an SMS transaction by IMSI and message reference.
func smsKey(dir, imsi string, mr []byte) string {
	if len(mr) == 0 {
		return dir + "/" + imsi + "/-"
	}
	return dir + "/" + imsi + "/" + strconv.Itoa(int(mr[0]))
}

type smsTxn struct {
	origin string
	at     time.Time
}

func (s *Server) track(key, origin string) {
	s.smsMu.Lock()
	defer s.smsMu.Unlock()
	now := time.Now()
	for k, t := range s.sms {
		if now.Sub(t.at) > 2*time.Minute {
			delete(s.sms, k)
		}
	}
	s.sms[key] = smsTxn{origin: origin, at: now}
}

func (s *Server) untrack(key string) string {
	s.smsMu.Lock()
	defer s.smsMu.Unlock()
	t, ok := s.sms[key]
	if !ok {
		return ""
	}
	delete(s.sms, key)
	return t.origin
}

// smscFor returns the SMSC unit for an SMSC address.
func (s *Server) smscFor(addr string) string {
	best, unit := -1, ""
	for _, r := range s.cfg.SMSCRoutes {
		if strings.HasPrefix(addr, r.Prefix) && len(r.Prefix) > best {
			best, unit = len(r.Prefix), r.Unit
		}
	}
	if unit == "" {
		unit = s.cfg.DefaultSMSC
	}
	return unit
}

// relay sends m to another GSUP client, naming the sender as source.
func (s *Server) relay(from string, to *Conn, m *Message, class byte) error {
	out := &Message{Type: m.Type}
	for _, ie := range m.IEs {
		if ie.Tag == IESourceName || ie.Tag == IEDestName || class != 0 && ie.Tag == IEMessageClass {
			continue
		}
		out.IEs = append(out.IEs, ie)
	}
	if class != 0 {
		out.Add(IEMessageClass, []byte{class})
	}
	out.Add(IESourceName, nameIE(from)).Add(IEDestName, nameIE(to.Name()))
	return to.send(out)
}

func (s *Server) smsError(c *Conn, m *Message, cause byte) {
	r := s.reply(m, m.Type+1)
	if mr := m.Get(IESMRPMR); mr != nil {
		r.Add(IESMRPMR, mr)
	}
	r.Add(IESMRPCause, []byte{cause})
	if !r.Has(IEMessageClass) {
		r.Add(IEMessageClass, []byte{ClassSMS})
	}
	_ = c.send(r)
}

// moForwardSM routes a mobile originated short message to its SMSC.
func (s *Server) moForwardSM(ctx context.Context, c *Conn, m *Message) {
	imsi := DecodeBCD(m.Get(IEIMSI))
	sub, mem, err := s.c.Load(ctx, imsi)
	switch {
	case err != nil:
		s.smsError(c, m, RPUnknownSubscriber)
		return
	case !mem.Services.SMS || !sub.SMS.Enabled:
		s.smsError(c, m, RPFacilityNotSubscribed)
		return
	case sub.SMS.MOBarred || sub.Barring.AllOutgoing:
		s.smsError(c, m, RPBarred)
		return
	}
	_, smsc := DecodeODA(m.Get(IESMRPDA))
	unit := s.smscFor(smsc)
	to := s.conn(unit)
	if unit == "" || to == nil {
		s.log.Warn("no SMSC for mobile originated SMS", "imsi", imsi, "smsc", smsc, "unit", unit)
		s.smsError(c, m, RPNetworkOutOfOrder)
		return
	}
	s.track(smsKey("mo", imsi, m.Get(IESMRPMR)), c.Name())
	if err := s.relay(c.Name(), to, m, ClassSMS); err != nil {
		s.untrack(smsKey("mo", imsi, m.Get(IESMRPMR)))
		s.smsError(c, m, RPNetworkOutOfOrder)
		return
	}
	s.c.Emit(ctx, model.Event{Type: "sms.mo", IMSI: imsi, MemberID: mem.ID, Interface: "GSUP", Node: c.Name(),
		Data: map[string]any{"smsc": smsc, "smsc_unit": unit}})
}

// mtForwardSM delivers a mobile terminated short message from an SMSC to
// the MSC/VLR (or SGSN) serving the subscriber.
func (s *Server) mtForwardSM(ctx context.Context, c *Conn, m *Message) {
	imsi := DecodeBCD(m.Get(IEIMSI))
	if t, d := DecodeODA(m.Get(IESMRPDA)); imsi == "" && t == ODAIMSI {
		imsi = d
	}
	sub, mem, err := s.c.Load(ctx, imsi)
	switch {
	case err != nil:
		s.smsError(c, m, RPUnknownSubscriber)
		return
	case !mem.Services.SMS || !sub.SMS.Enabled:
		s.smsError(c, m, RPFacilityNotSubscribed)
		return
	case sub.SMS.MTBarred:
		s.smsError(c, m, RPTransferRejected)
		return
	}
	var to *Conn
	if st, _ := s.c.Store.EPSState(ctx, imsi); st != nil {
		for _, name := range []string{st.VLRName, st.GSUPSGSN} {
			if name != "" {
				if to = s.conn(name); to != nil {
					break
				}
			}
		}
	}
	_, sc := DecodeODA(m.Get(IESMRPOA))
	if to == nil {
		s.waiting(ctx, sub, sc, c.Name())
		s.smsError(c, m, RPDestinationOutOfOrder)
		s.c.Emit(ctx, model.Event{Type: "sms.mt", IMSI: imsi, MemberID: mem.ID, Interface: "GSUP", Node: c.Name(), Result: "absent subscriber"})
		return
	}
	s.track(smsKey("mt", imsi, m.Get(IESMRPMR)), c.Name())
	if err := s.relay(c.Name(), to, m, ClassSMS); err != nil {
		s.untrack(smsKey("mt", imsi, m.Get(IESMRPMR)))
		s.smsError(c, m, RPNetworkOutOfOrder)
		return
	}
	s.c.Emit(ctx, model.Event{Type: "sms.mt", IMSI: imsi, MemberID: mem.ID, Interface: "GSUP", Node: to.Name(), Data: map[string]any{"smsc_unit": c.Name()}})
}

// waiting records message waiting data for an SMSC reached over GSUP.
func (s *Server) waiting(ctx context.Context, sub *model.Subscriber, scAddr, unit string) {
	s.c.UpdateEPSState(ctx, sub, func(st *model.EPSState) {
		st.MNRF = true
		host := gsupHostPrefix + unit
		if !slices.ContainsFunc(st.MWD, func(e model.MWDEntry) bool { return e.Host == host }) && len(st.MWD) < 32 {
			st.MWD = append(st.MWD, model.MWDEntry{SCAddress: scAddr, Host: host})
		}
	})
}

// smsResult relays results and errors of forwarded SMS transactions that
// came back without a Destination Name.
func (s *Server) smsResult(ctx context.Context, c *Conn, m *Message) {
	imsi := DecodeBCD(m.Get(IEIMSI))
	mr := m.Get(IESMRPMR)
	var origin string
	switch m.Type &^ 0x03 {
	case MsgMOForwardSMReq:
		origin = s.untrack(smsKey("mo", imsi, mr))
	case MsgMTForwardSMReq:
		origin = s.untrack(smsKey("mt", imsi, mr))
		if m.Type == MsgMTForwardSMErr && origin != "" {
			if cause := m.Get(IESMRPCause); len(cause) == 1 && (cause[0] == 22 || cause[0] == RPDestinationOutOfOrder) {
				if sub, err := s.c.Store.Subscriber(ctx, imsi); err == nil {
					s.waiting(ctx, sub, "", origin)
				}
			}
		}
	case MsgReadyForSMReq:
		return // answers to our alerts
	}
	if to := s.conn(origin); origin != "" && to != nil {
		_ = s.relay(c.Name(), to, m, ClassSMS)
	}
}

// readyForSM handles an MSC reporting that the handset has memory again.
func (s *Server) readyForSM(ctx context.Context, c *Conn, m *Message) {
	imsi := DecodeBCD(m.Get(IEIMSI))
	if _, err := s.c.Store.Subscriber(ctx, imsi); err != nil {
		s.smsError(c, m, RPUnknownSubscriber)
		return
	}
	r := s.reply(m, MsgReadyForSMRes)
	if mr := m.Get(IESMRPMR); mr != nil {
		r.Add(IESMRPMR, mr)
	}
	_ = c.send(r)
	reason := byte(2)
	if v := m.Get(IESMAlertReason); len(v) == 1 {
		reason = v[0]
	}
	go s.alertAll(imsi, reason, true)
}

// alertAll alerts every SMSC waiting for the subscriber: GSUP SMSCs with
// READY-FOR-SM and S6c SMS-GMSCs with Alert-Service-Centre.
func (s *Server) alertAll(imsi string, reason byte, fallback bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	st, _ := s.c.Store.EPSState(ctx, imsi)
	gsupWaiting, s6cWaiting := 0, 0
	if st != nil {
		for _, e := range st.MWD {
			if strings.HasPrefix(e.Host, gsupHostPrefix) {
				gsupWaiting++
			} else {
				s6cWaiting++
			}
		}
	}
	switch {
	case gsupWaiting+s6cWaiting > 0 && s.c.S6c != nil:
		s.c.S6c.AlertServiceCentres(ctx, imsi) // calls back AlertServiceCentre for GSUP entries
	case gsupWaiting > 0:
		for _, e := range st.MWD {
			if strings.HasPrefix(e.Host, gsupHostPrefix) {
				_ = s.alert(imsi, strings.TrimPrefix(e.Host, gsupHostPrefix), reason)
			}
		}
	case fallback && s.cfg.DefaultSMSC != "":
		_ = s.alert(imsi, s.cfg.DefaultSMSC, reason)
	}
}

// AlertServiceCentre sends READY-FOR-SM (MS present) to an SMSC connected
// over GSUP, the GSUP form of MAP Alert-Service-Centre.
func (s *Server) AlertServiceCentre(_ context.Context, imsi, unit string) error {
	return s.alert(imsi, strings.TrimPrefix(unit, gsupHostPrefix), 1)
}

func (s *Server) alert(imsi, unit string, reason byte) error {
	to := s.conn(unit)
	if to == nil {
		return ErrNotRegistered
	}
	m := (&Message{Type: MsgReadyForSMReq}).Add(IEIMSI, EncodeBCD(imsi)).Add(IESMRPMR, []byte{0}).
		Add(IESMAlertReason, []byte{reason}).Add(IEMessageClass, []byte{ClassSMS}).
		Add(IESourceName, nameIE(s.cfg.UnitName)).Add(IEDestName, nameIE(unit))
	return to.send(m)
}
