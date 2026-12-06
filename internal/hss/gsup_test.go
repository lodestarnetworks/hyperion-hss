package hss

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/auth"
	"lodestarnetworks.co.uk/hyperion/internal/config"
	"lodestarnetworks.co.uk/hyperion/internal/gsup"
	"lodestarnetworks.co.uk/hyperion/internal/model"
)

// ipaPeer is an independent IPA/GSUP client that behaves like OsmoMSC or
// OsmoSGSN: it answers the CCM identity request with libosmocore's ID_RESP
// layout, answers PING, and can acknowledge HLR-initiated requests.
type ipaPeer struct {
	t      *testing.T
	conn   net.Conn
	serno  string
	in     chan *gsup.Message // every GSUP message received
	pong   chan struct{}
	acked  chan struct{}
	closed chan struct{}
	auto   bool // acknowledge InsertSubscriberData and LocationCancel automatically
}

func dialIPA(t *testing.T, addr, serno string, auto bool) *ipaPeer {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	p := &ipaPeer{t: t, conn: conn, serno: serno, in: make(chan *gsup.Message, 64), pong: make(chan struct{}, 4),
		acked: make(chan struct{}), closed: make(chan struct{}), auto: auto}
	t.Cleanup(func() { _ = conn.Close() })
	go p.read()
	select {
	case <-p.acked:
	case <-p.closed:
	case <-time.After(3 * time.Second):
		t.Fatalf("%s: no IPA identity exchange", serno)
	}
	return p
}

func (p *ipaPeer) frame(proto byte, payload []byte) {
	b := make([]byte, 3, 3+len(payload))
	binary.BigEndian.PutUint16(b, uint16(len(payload)))
	b[2] = proto
	if _, err := p.conn.Write(append(b, payload...)); err != nil {
		p.t.Errorf("%s write: %v", p.serno, err)
	}
}

func (p *ipaPeer) read() {
	defer close(p.closed)
	acked := false
	for {
		var hdr [3]byte
		if _, err := io.ReadFull(p.conn, hdr[:]); err != nil {
			return
		}
		payload := make([]byte, binary.BigEndian.Uint16(hdr[:2]))
		if _, err := io.ReadFull(p.conn, payload); err != nil {
			return
		}
		switch hdr[2] {
		case 0xfe: // CCM
			switch payload[0] {
			case 0x00: // PING
				p.frame(0xfe, []byte{0x01})
			case 0x01:
				p.pong <- struct{}{}
			case 0x04: // ID_GET: answer each requested tag as libosmocore does
				resp := []byte{0x05}
				for i := 1; i+1 < len(payload); i += 2 {
					tag, val := payload[i+1], ""
					switch tag {
					case 0x00:
						val = p.serno
					case 0x01:
						val = "UNIT-00-00-00-00-00-00"
					}
					resp = append(resp, 0x00, byte(len(val)+2), tag)
					resp = append(resp, val...)
					resp = append(resp, 0x00)
				}
				p.frame(0xfe, resp)
			case 0x06: // ID_ACK
				if !acked {
					acked = true
					p.frame(0xfe, []byte{0x06})
					close(p.acked)
				}
			}
		case 0xee:
			if len(payload) < 2 || payload[0] != 0x05 {
				continue
			}
			m, err := gsup.Decode(payload[1:])
			if err != nil {
				p.t.Errorf("%s: undecodable GSUP: %v", p.serno, err)
				continue
			}
			if p.auto && (m.Type == gsup.MsgInsertDataReq || m.Type == gsup.MsgLocationCancelReq) {
				p.send((&gsup.Message{Type: m.Type + 2}).Add(gsup.IEIMSI, m.Get(gsup.IEIMSI)))
			}
			p.in <- m
		}
	}
}

func (p *ipaPeer) send(m *gsup.Message) {
	b, err := m.Encode()
	if err != nil {
		p.t.Fatal(err)
	}
	p.frame(0xee, append([]byte{0x05}, b...))
}

func (p *ipaPeer) expect(typ byte) *gsup.Message {
	p.t.Helper()
	for {
		select {
		case m := <-p.in:
			if m.Type == typ {
				return m
			}
			if m.Type&3 == 1 {
				p.t.Fatalf("%s: got %s (cause %x) while waiting for %s", p.serno, gsup.MsgName(m.Type), m.Get(gsup.IECause), gsup.MsgName(typ))
			}
		case <-time.After(5 * time.Second):
			p.t.Fatalf("%s: timed out waiting for %s", p.serno, gsup.MsgName(typ))
		}
	}
}

func req(typ byte, imsi string, ies ...gsup.IE) *gsup.Message {
	m := (&gsup.Message{Type: typ}).Add(gsup.IEIMSI, gsup.EncodeBCD(imsi))
	m.IEs = append(m.IEs, ies...)
	return m
}

func tuples(t *testing.T, m *gsup.Message) [][]gsup.IE {
	t.Helper()
	var out [][]gsup.IE
	for _, ie := range m.IEs {
		if ie.Tag == gsup.IEAuthTuple {
			sub, err := gsup.DecodeIEs(ie.Value)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, sub)
		}
	}
	return out
}

func ieOf(ies []gsup.IE, tag byte) []byte {
	for _, ie := range ies {
		if ie.Tag == tag {
			return ie.Value
		}
	}
	return nil
}

func waitState(t *testing.T, s *Server, imsi string, ok func(*model.EPSState) bool) *model.EPSState {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		st, _ := s.Core.Store.EPSState(context.Background(), imsi)
		if st != nil && ok(st) {
			return st
		}
		if time.Now().After(deadline) {
			t.Fatalf("serving state for %s never matched: %+v", imsi, st)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestGSUPOsmoMSCAndSGSN(t *testing.T) {
	s := startHSSWith(t, func(c *config.Config) {
		c.GSUP.Enabled, c.GSUP.Listen = true, "127.0.0.1:0"
		c.GSUP.AllowedUnits = []string{"MSC-A", "MSC-B", "SGSN-A"}
		c.GSUP.DSCP = 26
	})
	ctx := context.Background()
	const imsi = "999700000000001"
	sub, err := s.Core.Store.Subscriber(ctx, imsi)
	if err != nil {
		t.Fatal(err)
	}
	sub.EPS.NetworkAccessMode = "packet_and_circuit"
	if err := s.Core.Store.Put(ctx, sub); err != nil {
		t.Fatal(err)
	}
	addr := s.GSUPAddr.String()
	cs := gsup.IE{Tag: gsup.IECNDomain, Value: []byte{gsup.DomainCS}}
	ps := gsup.IE{Tag: gsup.IECNDomain, Value: []byte{gsup.DomainPS}}

	// An MSC that is not allow-listed is dropped after identifying itself.
	rogue := dialIPA(t, addr, "ROGUE-MSC", false)
	select {
	case <-rogue.closed:
	case <-time.After(3 * time.Second):
		t.Fatal("unlisted unit was not disconnected")
	}

	a := dialIPA(t, addr, "MSC-A", false)
	a.frame(0xfe, []byte{0x00})
	select {
	case <-a.pong:
	case <-time.After(2 * time.Second):
		t.Fatal("no PONG")
	}

	// SendAuthInfo: five quintuplets carrying GSM triplet values.
	a.send(req(gsup.MsgSendAuthInfoReq, imsi, cs, gsup.IE{Tag: gsup.IESourceName, Value: []byte("MSC-A")},
		gsup.IE{Tag: gsup.IEMessageClass, Value: []byte{1}}))
	sai := a.expect(gsup.MsgSendAuthInfoRes)
	if ieStr(sai, gsup.IEDestName) != "MSC-A" || string(sai.Get(gsup.IESourceName)) != "HLR-HYPERION\x00" || !bytes.Equal(sai.Get(gsup.IEMessageClass), []byte{1}) {
		t.Fatalf("routing IEs not mirrored: %+v", sai.IEs)
	}
	tv := tuples(t, sai)
	if len(tv) != 5 {
		t.Fatalf("got %d tuples", len(tv))
	}
	var lastSQN uint64
	for _, q := range tv {
		randV, autn, res, ck, ik := ieOf(q, gsup.IERAND), ieOf(q, gsup.IEAUTN), ieOf(q, gsup.IERES), ieOf(q, gsup.IECK), ieOf(q, gsup.IEIK)
		if len(randV) != 16 || len(autn) != 16 || len(ck) != 16 || len(ik) != 16 || len(res) != 8 {
			t.Fatalf("tuple sizes: %+v", q)
		}
		lastSQN = usimCheck(t, randV, autn, res, false)
		if !bytes.Equal(ieOf(q, gsup.IESRES), auth.C2(res)) || !bytes.Equal(ieOf(q, gsup.IEKc), auth.C3(ck, ik)) {
			t.Fatal("SRES/Kc do not follow c2/c3")
		}
	}

	// Re-synchronisation with an AUTS computed by the USIM.
	m, _ := auth.NewMilenage(testK, testOPc, true)
	sqnMS := (lastSQN>>5 + 1000) << 5
	randR := make([]byte, 16)
	_, _ = rand.Read(randR)
	sqnB := make([]byte, 8)
	binary.BigEndian.PutUint64(sqnB, sqnMS)
	sqnB = sqnB[2:]
	ak := m.F5Star(randR)
	auts := make([]byte, 0, 14)
	for i := range sqnB {
		auts = append(auts, sqnB[i]^ak[i])
	}
	auts = append(auts, m.F1Star(randR, sqnB, []byte{0, 0})...)
	a.send(req(gsup.MsgSendAuthInfoReq, imsi, cs, gsup.IE{Tag: gsup.IERAND, Value: randR}, gsup.IE{Tag: gsup.IEAUTS, Value: auts},
		gsup.IE{Tag: gsup.IENumVectorsReq, Value: []byte{1}}))
	tv = tuples(t, a.expect(gsup.MsgSendAuthInfoRes))
	if len(tv) != 1 {
		t.Fatalf("resync returned %d tuples", len(tv))
	}
	if got := usimCheck(t, ieOf(tv[0], gsup.IERAND), ieOf(tv[0], gsup.IEAUTN), ieOf(tv[0], gsup.IERES), false); got>>5 <= sqnMS>>5 {
		t.Fatalf("SQN %d not beyond the USIM's %d after resync", got>>5, sqnMS>>5)
	}
	auts[13] ^= 0xff
	a.send(req(gsup.MsgSendAuthInfoReq, imsi, cs, gsup.IE{Tag: gsup.IERAND, Value: randR}, gsup.IE{Tag: gsup.IEAUTS, Value: auts}))
	if e := a.expect(gsup.MsgSendAuthInfoErr); !bytes.Equal(e.Get(gsup.IECause), []byte{gsup.CauseMACFail}) {
		t.Fatalf("forged AUTS cause = %x", e.Get(gsup.IECause))
	}

	// UpdateLocation (CS): InsertSubscriberData first, then the result.
	a.send(req(gsup.MsgUpdateLocationReq, imsi, cs))
	isd := a.expect(gsup.MsgInsertDataReq)
	if gsup.DecodeLVBCD(isd.Get(gsup.IEMSISDN)) != "447700900001" || !bytes.Equal(isd.Get(gsup.IECNDomain), []byte{gsup.DomainCS}) {
		t.Fatalf("ISD = %+v", isd.IEs)
	}
	a.send(req(gsup.MsgInsertDataRes, imsi))
	a.expect(gsup.MsgUpdateLocationRes)
	waitState(t, s, imsi, func(st *model.EPSState) bool { return st.VLRName == "MSC-A" })

	// The subscriber moves to MSC-B: MSC-A gets LocationCancel (update).
	b := dialIPA(t, addr, "MSC-B", true)
	b.send(req(gsup.MsgUpdateLocationReq, imsi, cs))
	b.expect(gsup.MsgInsertDataReq)
	b.expect(gsup.MsgUpdateLocationRes)
	lc := a.expect(gsup.MsgLocationCancelReq)
	if !bytes.Equal(lc.Get(gsup.IECancelType), []byte{0}) || !bytes.Equal(lc.Get(gsup.IECNDomain), []byte{gsup.DomainCS}) {
		t.Fatalf("LocationCancel = %+v", lc.IEs)
	}
	a.send(req(gsup.MsgLocationCancelRes, imsi))
	waitState(t, s, imsi, func(st *model.EPSState) bool { return st.VLRName == "MSC-B" })

	// A provisioning change is pushed to the serving VLR.
	if err := s.Core.GSUP.PushSubscriberData(ctx, imsi); err != nil {
		t.Fatalf("push: %v", err)
	}
	b.expect(gsup.MsgInsertDataReq)

	// Check-IMEI against exact, TAC and regular-expression EIR rules.
	for _, e := range []*model.Equipment{
		{IMEI: "00101004000002", MemberID: "lodestar", Status: "blacklisted", Reason: "reported stolen"},
		{IMEI: "8699[0-9]+", Regex: true, IMSI: "99970000000000[0-9]", Status: "blacklisted"},
	} {
		if err := s.Core.Store.Put(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	s.Core.InvalidateEIR()
	for imei, want := range map[string]byte{"001010040000026": 1, "490154203237518": 0, "869900000000010": 1} {
		b.send(req(gsup.MsgCheckIMEIReq, imsi, gsup.IE{Tag: gsup.IEIMEI, Value: gsup.EncodeLVBCD(imei)}))
		if r := b.expect(gsup.MsgCheckIMEIRes); !bytes.Equal(r.Get(gsup.IEIMEIResult), []byte{want}) {
			t.Fatalf("IMEI %s result = %x, want %d", imei, r.Get(gsup.IEIMEIResult), want)
		}
	}
	// The regular-expression rule is bound to IMSIs ...0-9, so another
	// member's subscriber with the same IMEI is not affected.
	if st := s.Core.EquipmentStatus(ctx, "valley-mobile", "869900000000010", "999710000000001"); st != "whitelisted" {
		t.Fatalf("IMSI-bound regex rule leaked: %s", st)
	}

	// UpdateLocation (PS) from an SGSN carries PDP contexts.
	g := dialIPA(t, addr, "SGSN-A", false)
	g.send(req(gsup.MsgUpdateLocationReq, imsi, ps))
	isd = g.expect(gsup.MsgInsertDataReq)
	if !isd.Has(gsup.IEPDPInfoCompl) {
		t.Fatal("PDP-Info-Complete missing")
	}
	apns := map[string]bool{}
	for _, ie := range isd.IEs {
		if ie.Tag == gsup.IEPDPInfo {
			sub, _ := gsup.DecodeIEs(ie.Value)
			apns[gsup.DecodeAPN(ieOf(sub, gsup.IEAPN))] = true
		}
	}
	if !apns["internet"] || !apns["ims"] {
		t.Fatalf("PDP contexts = %v", apns)
	}
	g.send(req(gsup.MsgInsertDataRes, imsi))
	g.expect(gsup.MsgUpdateLocationRes)
	waitState(t, s, imsi, func(st *model.EPSState) bool { return st.GSUPSGSN == "SGSN-A" && st.VLRName == "MSC-B" })

	// A stale PurgeMS from MSC-A leaves MSC-B registered; MSC-B's own purge clears it.
	a.send(req(gsup.MsgPurgeMSReq, imsi, cs))
	a.expect(gsup.MsgPurgeMSRes)
	b.send(req(gsup.MsgPurgeMSReq, imsi, cs))
	b.expect(gsup.MsgPurgeMSRes)
	waitState(t, s, imsi, func(st *model.EPSState) bool { return st.VLRName == "" && st.GSUPSGSN == "SGSN-A" })

	// Withdrawal cancels the SGSN registration with cancel type withdraw.
	go func() { _ = s.Core.GSUP.Withdraw(ctx, imsi) }()
	lc = g.expect(gsup.MsgLocationCancelReq)
	if !bytes.Equal(lc.Get(gsup.IECancelType), []byte{1}) {
		t.Fatalf("withdraw cancel type = %x", lc.Get(gsup.IECancelType))
	}
	g.send(req(gsup.MsgLocationCancelRes, imsi))
	waitState(t, s, imsi, func(st *model.EPSState) bool { return st.GSUPSGSN == "" })

	// Members without 2G/3G service and unknown IMSIs are refused.
	a.send(req(gsup.MsgUpdateLocationReq, "999710000000001", ps))
	if e := a.expect(gsup.MsgUpdateLocationErr); !bytes.Equal(e.Get(gsup.IECause), []byte{gsup.CauseGPRSNotAllowed}) {
		t.Fatalf("no-legacy cause = %x", e.Get(gsup.IECause))
	}
	a.send(req(gsup.MsgSendAuthInfoReq, "999709999999999", cs))
	if e := a.expect(gsup.MsgSendAuthInfoErr); !bytes.Equal(e.Get(gsup.IECause), []byte{gsup.CauseIMSIUnknown}) {
		t.Fatalf("unknown IMSI cause = %x", e.Get(gsup.IECause))
	}
	a.send(req(0x50, imsi)) // ePDG tunnel requests are not served by the HLR
	if e := a.expect(0x51); !bytes.Equal(e.Get(gsup.IECause), []byte{gsup.CauseMsgTypeNotImpl}) {
		t.Fatalf("unsupported message cause = %x", e.Get(gsup.IECause))
	}
	a.send(req(gsup.MsgProcSSReq, imsi)) // ProcessSS needs a session
	if e := a.expect(gsup.MsgProcSSErr); !bytes.Equal(e.Get(gsup.IECause), []byte{gsup.CauseProtoErrUnspec}) {
		t.Fatalf("sessionless ProcessSS cause = %x", e.Get(gsup.IECause))
	}

	// GSUP shows in the trace with key material redacted.
	found := false
	for _, e := range s.Core.Trace.Query(imsi, "MSC-A", "SendAuthInfo-Result", 10) {
		found = true
		for _, n := range e.AVPs {
			for _, c := range n.Children {
				if (c.Name == "Kc" || c.Name == "CK" || c.Name == "IK" || c.Name == "RES" || c.Name == "SRES") && c.Value != "«redacted»" {
					t.Fatalf("%s leaked into the trace", c.Name)
				}
			}
		}
	}
	if !found {
		t.Fatal("GSUP exchange missing from the trace")
	}
	peers := s.GSUP.Peers()
	if len(peers) < 3 {
		t.Fatalf("peers = %+v", peers)
	}
}
