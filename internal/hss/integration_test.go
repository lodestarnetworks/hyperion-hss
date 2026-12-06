package hss

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	gd "github.com/fiorix/go-diameter/v4/diam"
	gavp "github.com/fiorix/go-diameter/v4/diam/avp"
	gdt "github.com/fiorix/go-diameter/v4/diam/datatype"
	gdict "github.com/fiorix/go-diameter/v4/diam/dict"

	"lodestarnetworks.co.uk/hyperion/internal/auth"
	"lodestarnetworks.co.uk/hyperion/internal/config"
	"lodestarnetworks.co.uk/hyperion/internal/core"
	d "lodestarnetworks.co.uk/hyperion/internal/diameter"
)

var (
	testK, _   = hex.DecodeString("465b5ce8b199b49faa5f0a2ee238a6bc")
	testOPc, _ = hex.DecodeString("cd63cb71954a9f4e48a5994e37a02baf")
)

const adminPW = "integration-test-password"

func startHSS(t *testing.T) *Server { t.Helper(); return startHSSWith(t, nil) }

// startHSSWith starts a seeded HSS after mod adjusts the test configuration.
func startHSSWith(t *testing.T, mod func(*config.Config)) *Server {
	t.Helper()
	cfg := config.Default()
	cfg.Site.ID, cfg.Site.Name = "test-site", "Test"
	cfg.Diameter.OriginHost, cfg.Diameter.OriginRealm = "hss01.cnf.test", "cnf.test"
	cfg.Diameter.Listen = []config.Listener{{Transport: "tcp", Address: "127.0.0.1:0"}}
	cfg.Diameter.WatchdogInterval = config.Duration{Duration: 30 * time.Second}
	cfg.Database.DSN = filepath.Join(t.TempDir(), "hss.db")
	cfg.HTTP.Listen = "127.0.0.1:0"
	cfg.Security.AdminPassword = adminPW
	if mod != nil {
		mod(cfg)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s, err := New(context.Background(), cfg, log, "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SeedDemo(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		s.Shutdown(ctx)
	})
	return s
}

// usim verifies vectors exactly as a USIM and ME would.
func usimCheck(t *testing.T, randV, autn, xres []byte, wantSep bool) uint64 {
	t.Helper()
	m, _ := auth.NewMilenage(testK, testOPc, true)
	res, _, _, ak := m.F2345(randV)
	if !bytes.Equal(res, xres) {
		t.Fatalf("XRES mismatch: %x vs %x", xres, res)
	}
	sqn := make([]byte, 6)
	for i := range sqn {
		sqn[i] = autn[i] ^ ak[i]
	}
	if mac := m.F1(randV, sqn, autn[6:8]); !bytes.Equal(mac, autn[8:16]) {
		t.Fatalf("AUTN MAC-A does not verify")
	}
	if sep := autn[6]&0x80 != 0; sep != wantSep {
		t.Fatalf("AMF separation bit = %v, want %v", sep, wantSep)
	}
	return auth.SQNFromBytes(sqn)
}

// --- Part A: interoperability with an independent Diameter stack ------------------

func TestInteropGoDiameterMME(t *testing.T) {
	s := startHSS(t)
	conn, err := net.Dial("tcp", s.DiameterAddrs[0].String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	host, realm := gdt.DiameterIdentity("gd-mme.epc.mnc070.mcc999.3gppnetwork.org"), gdt.DiameterIdentity("epc.mnc070.mcc999.3gppnetwork.org")
	cer := gd.NewRequest(gd.CapabilitiesExchange, 0, gdict.Default)
	cer.NewAVP(gavp.OriginHost, gavp.Mbit, 0, host)
	cer.NewAVP(gavp.OriginRealm, gavp.Mbit, 0, realm)
	cer.NewAVP(gavp.HostIPAddress, gavp.Mbit, 0, gdt.Address(net.ParseIP("127.0.0.1")))
	cer.NewAVP(gavp.VendorID, gavp.Mbit, 0, gdt.Unsigned32(10415))
	cer.NewAVP(gavp.ProductName, 0, 0, gdt.UTF8String("go-diameter"))
	cer.NewAVP(gavp.VendorSpecificApplicationID, gavp.Mbit, 0, &gd.GroupedAVP{AVP: []*gd.AVP{
		gd.NewAVP(gavp.AuthApplicationID, gavp.Mbit, 0, gdt.Unsigned32(d.AppS6a)), gd.NewAVP(gavp.VendorID, gavp.Mbit, 0, gdt.Unsigned32(10415))}})
	if _, err := cer.WriteTo(conn); err != nil {
		t.Fatal(err)
	}
	cea, err := gd.ReadMessage(conn, gdict.Default)
	if err != nil {
		t.Fatalf("go-diameter could not decode CEA: %v", err)
	}
	if rc, _ := cea.FindAVP(gavp.ResultCode, 0); rc == nil || rc.Data.(gdt.Unsigned32) != 2001 {
		t.Fatalf("CEA result = %v", rc)
	}
	plmn, _ := auth.EncodePLMN("999", "70")
	air := gd.NewRequest(gd.AuthenticationInformation, d.AppS6a, gdict.Default)
	air.NewAVP(gavp.SessionID, gavp.Mbit, 0, gdt.UTF8String("gd-mme;1;1"))
	air.NewAVP(gavp.AuthSessionState, gavp.Mbit, 0, gdt.Enumerated(1))
	air.NewAVP(gavp.OriginHost, gavp.Mbit, 0, host)
	air.NewAVP(gavp.OriginRealm, gavp.Mbit, 0, realm)
	air.NewAVP(gavp.DestinationRealm, gavp.Mbit, 0, gdt.DiameterIdentity("epc.mnc070.mcc999.3gppnetwork.org"))
	air.NewAVP(gavp.UserName, gavp.Mbit, 0, gdt.UTF8String("999700000000001"))
	air.NewAVP(gavp.VisitedPLMNID, gavp.Vbit|gavp.Mbit, 10415, gdt.OctetString(plmn))
	air.NewAVP(gavp.RequestedEUTRANAuthenticationInfo, gavp.Vbit|gavp.Mbit, 10415, &gd.GroupedAVP{AVP: []*gd.AVP{
		gd.NewAVP(gavp.NumberOfRequestedVectors, gavp.Vbit|gavp.Mbit, 10415, gdt.Unsigned32(3)),
		gd.NewAVP(gavp.ImmediateResponsePreferred, gavp.Vbit|gavp.Mbit, 10415, gdt.Unsigned32(0))}})
	if _, err := air.WriteTo(conn); err != nil {
		t.Fatal(err)
	}
	aia, err := gd.ReadMessage(conn, gdict.Default)
	if err != nil {
		t.Fatalf("go-diameter could not decode AIA: %v", err)
	}
	if rc, _ := aia.FindAVP(gavp.ResultCode, 0); rc == nil || rc.Data.(gdt.Unsigned32) != 2001 {
		t.Fatalf("AIA result = %v\n%s", rc, aia)
	}
	vecs, err := aia.FindAVPsWithPath([]interface{}{gavp.AuthenticationInfo, gavp.EUTRANVector}, 10415)
	if err != nil || len(vecs) != 3 {
		t.Fatalf("expected 3 E-UTRAN vectors, got %d (%v)", len(vecs), err)
	}
	var last uint64
	for _, v := range vecs {
		var randV, xres, autn, kasme []byte
		for _, c := range v.Data.(*gd.GroupedAVP).AVP {
			switch c.Code {
			case gavp.RAND:
				randV = []byte(c.Data.(gdt.OctetString))
			case gavp.XRES:
				xres = []byte(c.Data.(gdt.OctetString))
			case gavp.AUTN:
				autn = []byte(c.Data.(gdt.OctetString))
			case gavp.KASME:
				kasme = []byte(c.Data.(gdt.OctetString))
			}
		}
		sqn := usimCheck(t, randV, autn, xres, true)
		if sqn <= last {
			t.Fatalf("SQN not increasing: %x after %x", sqn, last)
		}
		last = sqn
		m, _ := auth.NewMilenage(testK, testOPc, true)
		_, ck, ik, _ := m.F2345(randV)
		sx := make([]byte, 6)
		for i := range sx {
			sx[i] = autn[i]
		}
		if !bytes.Equal(kasme, auth.KASME(ck, ik, plmn, sx)) {
			t.Fatal("KASME does not match TS 33.401 derivation")
		}
	}
	// ULR decoded by go-diameter's S6a dictionary.
	ulr := gd.NewRequest(gd.UpdateLocation, d.AppS6a, gdict.Default)
	ulr.NewAVP(gavp.SessionID, gavp.Mbit, 0, gdt.UTF8String("gd-mme;1;2"))
	ulr.NewAVP(gavp.AuthSessionState, gavp.Mbit, 0, gdt.Enumerated(1))
	ulr.NewAVP(gavp.OriginHost, gavp.Mbit, 0, host)
	ulr.NewAVP(gavp.OriginRealm, gavp.Mbit, 0, realm)
	ulr.NewAVP(gavp.DestinationRealm, gavp.Mbit, 0, gdt.DiameterIdentity("epc.mnc070.mcc999.3gppnetwork.org"))
	ulr.NewAVP(gavp.UserName, gavp.Mbit, 0, gdt.UTF8String("999700000000001"))
	ulr.NewAVP(gavp.RATType, gavp.Mbit|gavp.Vbit, 10415, gdt.Enumerated(1004))
	ulr.NewAVP(gavp.ULRFlags, gavp.Vbit|gavp.Mbit, 10415, gdt.Unsigned32(1<<1|1<<5))
	ulr.NewAVP(gavp.VisitedPLMNID, gavp.Vbit|gavp.Mbit, 10415, gdt.OctetString(plmn))
	if _, err := ulr.WriteTo(conn); err != nil {
		t.Fatal(err)
	}
	ula, err := gd.ReadMessage(conn, gdict.Default)
	if err != nil {
		t.Fatalf("go-diameter could not decode ULA: %v", err)
	}
	if rc, _ := ula.FindAVP(gavp.ResultCode, 0); rc == nil || rc.Data.(gdt.Unsigned32) != 2001 {
		t.Fatalf("ULA result = %v\n%s", rc, ula)
	}
	ms, err := ula.FindAVPsWithPath([]interface{}{gavp.SubscriptionData, gavp.MSISDN}, 10415)
	if err != nil || len(ms) != 1 || core.DecodeTBCD([]byte(ms[0].Data.(gdt.OctetString))) != "447700900001" {
		t.Fatalf("MSISDN in Subscription-Data = %v %v", ms, err)
	}
	apns, err := ula.FindAVPsWithPath([]interface{}{gavp.SubscriptionData, gavp.APNConfigurationProfile, gavp.APNConfiguration}, 10415)
	if err != nil || len(apns) != 2 {
		t.Fatalf("expected 2 APN configurations, got %d (%v)", len(apns), err)
	}
}

// --- Part B: full procedures with simulated network elements ---------------------

type element struct {
	node *d.Node
	in   chan *d.Message
}

func newElement(t *testing.T, s *Server, host, realm string, apps map[d.AppSpec][]uint32) *element {
	t.Helper()
	e := &element{in: make(chan *d.Message, 16)}
	e.node = d.NewNode(d.Config{OriginHost: host, OriginRealm: realm, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Peers:  []d.PeerConfig{{Host: "hss01.cnf.test", Realm: "cnf.test", Address: s.DiameterAddrs[0].String(), Transport: "tcp", Connect: true}},
		Routes: []d.Route{{Realm: "*", Peers: []string{"hss01.cnf.test"}}}})
	for app, cmds := range apps {
		for _, cmd := range cmds {
			e.node.Handle(app, cmd, func(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
				e.in <- req
				a := req.Answer().Result(d.ResultSuccess)
				a.Add(d.AuthSessionState.U32(1))
				return a
			})
		}
	}
	e.node.Start()
	t.Cleanup(func() { ctx, c := context.WithTimeout(context.Background(), time.Second); e.node.Close(ctx); c() })
	deadline := time.Now().Add(5 * time.Second)
	for e.node.OpenPeers() == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%s could not connect to the HSS", host)
		}
		time.Sleep(20 * time.Millisecond)
	}
	return e
}

func (e *element) send(t *testing.T, app, cmd uint32, destRealm string, avps ...*d.AVP) *d.Message {
	t.Helper()
	m := d.NewRequest(cmd, app)
	m.Add(d.SessionID.Str(e.node.NewSessionID()), d.VendorSpecificApplicationID.Group(d.VendorID.U32(10415), d.AuthApplicationID.U32(app)),
		d.AuthSessionState.U32(1))
	h, r := e.node.Identity()
	m.Add(d.OriginHost.Str(h), d.OriginRealm.Str(r), d.DestinationRealm.Str(destRealm))
	m.Add(avps...)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ans, err := e.node.Send(ctx, m)
	if err != nil {
		t.Fatalf("send %s: %v", d.CommandAbbrev(app, cmd, true), err)
	}
	return ans
}

func result(m *d.Message) uint32 { c, _, _ := m.ResultCodes(); return c }

func plmnAVP(mcc, mnc string) *d.AVP {
	b, _ := auth.EncodePLMN(mcc, mnc)
	return d.VisitedPLMNID.Raw(b)
}

const lodestarRealm = "epc.mnc070.mcc999.3gppnetwork.org"

func ulr(t *testing.T, e *element, imsi, mcc, mnc string) *d.Message {
	return e.send(t, d.AppS6a, d.CmdUpdateLocation, lodestarRealm, d.UserName.Str(imsi), d.RATType.U32(1004),
		d.ULRFlags.U32(1<<1), plmnAVP(mcc, mnc))
}

func TestS6aProceduresAndFederationPolicy(t *testing.T) {
	s := startHSS(t)
	s6aApp := d.AppSpec{ID: d.AppS6a, Vendor: 10415}
	mme1 := newElement(t, s, "mme1.epc.mnc070.mcc999.3gppnetwork.org", lodestarRealm, map[d.AppSpec][]uint32{s6aApp: {d.CmdCancelLocation, d.CmdInsertSubscriberData}})
	mme2 := newElement(t, s, "mme2.epc.mnc071.mcc999.3gppnetwork.org", "epc.mnc071.mcc999.3gppnetwork.org", map[d.AppSpec][]uint32{s6aApp: {d.CmdCancelLocation, d.CmdInsertSubscriberData}})

	// Home attach: full Subscription-Data.
	a := ulr(t, mme1, "999700000000001", "999", "70")
	if result(a) != 2001 {
		t.Fatalf("home ULR result %d", result(a))
	}
	sd := a.Find(d.SubscriptionData)
	if core.DecodeTBCD(sd.Child(d.MSISDN).Bytes()) != "447700900001" {
		t.Fatal("MSISDN missing from Subscription-Data")
	}
	prof := sd.Child(d.APNConfigurationProfile)
	if prof.Child(d.ContextIdentifier).Uint32() != 1 || len(prof.ChildrenOf(d.APNConfiguration)) != 2 {
		t.Fatalf("APN profile wrong: default ctx %d, %d APNs", prof.Child(d.ContextIdentifier).Uint32(), len(prof.ChildrenOf(d.APNConfiguration)))
	}
	if sd.Path(d.AMBR, d.MaxRequestedBandwidthDL).Uint32() != 300_000_000 {
		t.Fatal("UE-AMBR downlink wrong")
	}

	// The same subscriber roams onto Valley Community Mobile (active agreement):
	// the HSS cancels the old MME and enables local breakout.
	a = ulr(t, mme2, "999700000000001", "999", "71")
	if result(a) != 2001 {
		t.Fatalf("federation roaming ULR result %d", result(a))
	}
	for _, c := range a.Path(d.SubscriptionData, d.APNConfigurationProfile).ChildrenOf(d.APNConfiguration) {
		if c.Child(d.VPLMNDynamicAddressAllowed).Uint32() != 1 {
			t.Fatal("local breakout not granted for an agreement with local_breakout")
		}
	}
	select {
	case clr := <-mme1.in:
		if clr.Code != d.CmdCancelLocation || clr.U32(d.CancellationType) != 0 || clr.UserNameValue() != "999700000000001" {
			t.Fatalf("unexpected request at old MME: %s", d.CommandAbbrev(clr.AppID, clr.Code, true))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("old MME did not receive Cancel-Location")
	}

	exp := func(m *d.Message) uint32 {
		c, v, ok := m.ResultCodes()
		if !ok || v != 10415 {
			return 0
		}
		return c
	}
	// Agreement in testing: only test subscribers.
	if c := exp(ulr(t, mme2, "999700000000002", "999", "72")); c != d.ExpErrorRoamingNotAllowed {
		t.Fatalf("non-test subscriber on testing agreement: %d", c)
	}
	if c := result(ulr(t, mme2, "999700000000003", "999", "72")); c != 2001 {
		t.Fatalf("test subscriber on testing agreement: %d", c)
	}
	// No agreement Valley → Harbour; and no access outside the federation.
	if c := exp(ulr(t, mme2, "999710000000001", "999", "72")); c != d.ExpErrorRoamingNotAllowed {
		t.Fatalf("roaming without agreement: %d", c)
	}
	if c := exp(ulr(t, mme2, "999700000000001", "234", "15")); c != d.ExpErrorRoamingNotAllowed {
		t.Fatalf("roaming outside federation: %d", c)
	}
	if c := exp(ulr(t, mme1, "001010000000001", "999", "70")); c != d.ExpErrorUserUnknown {
		t.Fatalf("unknown IMSI: %d", c)
	}

	// AIR with re-synchronisation: the USIM is ahead of the HSS.
	air := func(extra ...*d.AVP) *d.Message {
		return mme1.send(t, d.AppS6a, d.CmdAuthenticationInfo, lodestarRealm, d.UserName.Str("999700000000002"), plmnAVP("999", "70"),
			d.RequestedEUTRANAuthInfo.Group(append([]*d.AVP{d.NumberOfRequestedVectors.U32(1)}, extra...)...))
	}
	v := air().Path(d.AuthenticationInfo, d.EUTRANVector)
	sqn := usimCheck(t, v.Child(d.RAND).Bytes(), v.Child(d.AUTN).Bytes(), v.Child(d.XRES).Bytes(), true)
	m, _ := auth.NewMilenage(testK, testOPc, true)
	sqnMS := sqn + 500<<5
	randV := v.Child(d.RAND).Bytes()
	akS, sq := m.F5Star(randV), auth.SQNBytes(sqnMS)
	auts := make([]byte, 14)
	for i := 0; i < 6; i++ {
		auts[i] = sq[i] ^ akS[i]
	}
	copy(auts[6:], m.F1Star(randV, sq, []byte{0, 0}))
	v = air(d.ReSynchronizationInfo.Raw(append(append([]byte(nil), randV...), auts...))).Path(d.AuthenticationInfo, d.EUTRANVector)
	if v == nil {
		t.Fatal("no vector after resync")
	}
	if n := usimCheck(t, v.Child(d.RAND).Bytes(), v.Child(d.AUTN).Bytes(), v.Child(d.XRES).Bytes(), true); n>>5 != sqnMS>>5+1 {
		t.Fatalf("after resync SEQ = %d, want %d", n>>5, sqnMS>>5+1)
	}
	auts[13] ^= 0xff
	if c := exp(air(d.ReSynchronizationInfo.Raw(append(append([]byte(nil), randV...), auts...)))); c != d.ExpAuthenticationDataUnavailable {
		t.Fatalf("forged AUTS accepted: %d", c)
	}

	// Purge from the current MME freezes the M-TMSI.
	pua := mme2.send(t, d.AppS6a, d.CmdPurgeUE, lodestarRealm, d.UserName.Str("999700000000001"))
	if pua.U32(d.PUAFlags)&1 == 0 {
		t.Fatal("PUA did not set freeze M-TMSI")
	}

	// S13 EIR: blacklisted TAC.
	eir := newElement(t, s, "eir-client.epc.mnc070.mcc999.3gppnetwork.org", lodestarRealm, map[d.AppSpec][]uint32{{ID: d.AppS13, Vendor: 10415}: {d.CmdMEIdentityCheck}})
	eca := eir.send(t, d.AppS13, d.CmdMEIdentityCheck, lodestarRealm, d.TerminalInformation.Group(d.IMEI.Str("00101005000002"), d.SoftwareVersion.Str("01")))
	if eca.U32(d.EquipmentStatus) != 1 {
		t.Fatalf("blacklisted TAC returned status %d", eca.U32(d.EquipmentStatus))
	}
	eca = eir.send(t, d.AppS13, d.CmdMEIdentityCheck, lodestarRealm, d.TerminalInformation.Group(d.IMEI.Str("49015420323751")))
	if eca.U32(d.EquipmentStatus) != 0 {
		t.Fatal("unknown IMEI should be whitelisted by default")
	}

	// Provisioning change through the REST API pushes Insert-Subscriber-Data.
	ulr(t, mme2, "999700000000003", "999", "70")
	cl := login(t, s)
	var sub map[string]any
	getJSON(t, cl, s, "/api/v1/subscribers/999700000000003", &sub)
	sub["eps"].(map[string]any)["ambr_dl"] = 123_000_000
	for _, k := range []string{"created_at", "updated_at", "version", "site"} {
		delete(sub, k)
	}
	b, _ := json.Marshal(sub)
	req, _ := http.NewRequest(http.MethodPut, "http://"+s.HTTPAddr.String()+"/api/v1/subscribers/999700000000003", bytes.NewReader(b))
	req.Header.Set("X-HSS-CSRF", "1")
	req.Header.Set("Content-Type", "application/json")
	resp, err := cl.Do(req)
	if err != nil || resp.StatusCode != 200 {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("PUT subscriber: %v %s", err, body)
	}
	deadline := time.After(5 * time.Second)
	for {
		select {
		case r := <-mme2.in:
			if r.Code == d.CmdInsertSubscriberData && r.UserNameValue() == "999700000000003" {
				if r.Path(d.SubscriptionData, d.AMBR, d.MaxRequestedBandwidthDL).Uint32() != 123_000_000 {
					t.Fatal("IDR carried stale AMBR")
				}
				return
			}
		case <-deadline:
			t.Fatal("serving MME did not receive Insert-Subscriber-Data after provisioning change")
		}
	}
}

func TestIMSCxShSWx(t *testing.T) {
	s := startHSS(t)
	const domain = "ims.mnc070.mcc999.3gppnetwork.org"
	impi, impu := "999700000000001@"+domain, "sip:+447700900001@"+domain
	cscf := newElement(t, s, "scscf.ims.mnc070.mcc999.3gppnetwork.org", domain,
		map[d.AppSpec][]uint32{{ID: d.AppCx, Vendor: 10415}: {d.CmdRegistrationTermination, d.CmdPushProfile}})
	exp := func(m *d.Message) uint32 { c, _, _ := m.ResultCodes(); return c }

	uaa := cscf.send(t, d.AppCx, d.CmdUserAuthorization, domain, d.UserName.Str(impi), d.PublicIdentity.Str(impu), d.VisitedNetworkIdentifier.Str(domain))
	if exp(uaa) != d.ExpFirstRegistration || uaa.Path(d.ServerCapabilities, d.ServerName).String() == "" {
		t.Fatalf("UAA = %d", exp(uaa))
	}
	maa := cscf.send(t, d.AppCx, d.CmdMultimediaAuth, domain, d.UserName.Str(impi), d.PublicIdentity.Str(impu), d.SIPNumberAuthItems.U32(1),
		d.SIPAuthDataItem.Group(d.SIPAuthenticationScheme.Str("Digest-AKAv1-MD5")), d.ServerName.Str("sip:scscf.ims.mnc070.mcc999.3gppnetwork.org:6060"))
	item := maa.Find(d.SIPAuthDataItem)
	sa := item.Child(d.SIPAuthenticate).Bytes()
	if len(sa) != 32 {
		t.Fatalf("SIP-Authenticate length %d", len(sa))
	}
	usimCheck(t, sa[:16], sa[16:], item.Child(d.SIPAuthorization).Bytes(), false)
	saa := cscf.send(t, d.AppCx, d.CmdServerAssignment, domain, d.UserName.Str(impi), d.PublicIdentity.Str(impu),
		d.ServerName.Str("sip:scscf.ims.mnc070.mcc999.3gppnetwork.org:6060"), d.ServerAssignmentType.U32(1), d.UserDataAlreadyAvailable.U32(0))
	xml := string(saa.Find(d.CxUserData).Bytes())
	if exp(saa) != 2001 || !strings.Contains(xml, "<PrivateID>"+impi+"</PrivateID>") || !strings.Contains(xml, "tel:+447700900001") || !strings.Contains(xml, "<Method>INVITE</Method>") {
		t.Fatalf("SAA user data wrong (%d):\n%s", exp(saa), xml)
	}
	lia := cscf.send(t, d.AppCx, d.CmdLocationInfo, domain, d.PublicIdentity.Str("tel:+447700900001"))
	if lia.Str(d.ServerName) != "sip:scscf.ims.mnc070.mcc999.3gppnetwork.org:6060" {
		t.Fatalf("LIA server = %q", lia.Str(d.ServerName))
	}
	if c := exp(cscf.send(t, d.AppCx, d.CmdUserAuthorization, domain, d.UserName.Str(impi), d.PublicIdentity.Str(impu), d.VisitedNetworkIdentifier.Str(domain))); c != d.ExpSubsequentRegistration {
		t.Fatalf("second UAA = %d", c)
	}
	// Valley subscribers may roam onto Lodestar for data and SMS but not voice.
	vimpi := "999710000000002@ims.mnc071.mcc999.3gppnetwork.org"
	if c := exp(cscf.send(t, d.AppCx, d.CmdUserAuthorization, "ims.mnc071.mcc999.3gppnetwork.org", d.UserName.Str(vimpi),
		d.PublicIdentity.Str("sip:+447700900502@ims.mnc071.mcc999.3gppnetwork.org"), d.VisitedNetworkIdentifier.Str(domain))); c != d.ExpErrorRoamingNotAllowed {
		t.Fatalf("IMS roaming without voice agreement: %d", c)
	}
	// IMPI/IMPU mismatch across members is rejected.
	if c := exp(cscf.send(t, d.AppCx, d.CmdUserAuthorization, domain, d.UserName.Str(impi), d.PublicIdentity.Str("sip:+447700900502@ims.mnc071.mcc999.3gppnetwork.org"))); c != d.ExpErrorIdentitiesDontMatch {
		t.Fatalf("cross-member identities: %d", c)
	}

	// Sh: user state and transparent data with sequence numbers.
	as := newElement(t, s, "mmtel.ims.mnc070.mcc999.3gppnetwork.org", domain, map[d.AppSpec][]uint32{{ID: d.AppSh, Vendor: 10415}: {d.CmdPushNotification}})
	uda := as.send(t, d.AppSh, d.CmdUserData, domain, d.UserIdentity.Group(d.PublicIdentity.Str(impu)), d.DataReference.U32(11), d.DataReference.U32(12))
	if body := string(uda.Find(d.ShUserData).Bytes()); !strings.Contains(body, "<IMSUserState>1</IMSUserState>") || !strings.Contains(body, "<S-CSCFName>") {
		t.Fatalf("UDA:\n%s", body)
	}
	put := func(seq int, data string) uint32 {
		x := `<Sh-Data><RepositoryData><ServiceIndication>MMTEL-Services</ServiceIndication><SequenceNumber>` + itoa(seq) + `</SequenceNumber><ServiceData>` + data + `</ServiceData></RepositoryData></Sh-Data>`
		return exp(as.send(t, d.AppSh, d.CmdProfileUpdate, domain, d.UserIdentity.Group(d.PublicIdentity.Str(impu)), d.DataReference.U32(0), d.ShUserData.Raw([]byte(x))))
	}
	if c := put(0, "<cdiv active='1'/>"); c != 2001 {
		t.Fatalf("create repository data: %d", c)
	}
	if c := put(0, "<x/>"); c != d.ExpErrorTransparentDataOutOfSync {
		t.Fatalf("stale sequence accepted: %d", c)
	}
	if c := put(1, "<cdiv active='0'/>"); c != 2001 {
		t.Fatalf("update repository data: %d", c)
	}
	uda = as.send(t, d.AppSh, d.CmdUserData, domain, d.UserIdentity.Group(d.PublicIdentity.Str(impu)), d.DataReference.U32(0), d.ServiceIndication.Raw([]byte("MMTEL-Services")))
	if body := string(uda.Find(d.ShUserData).Bytes()); !strings.Contains(body, "<SequenceNumber>1</SequenceNumber>") || !strings.Contains(body, "active='0'") {
		t.Fatalf("repository read back:\n%s", body)
	}

	// SWx: EAP-AKA' for Wi-Fi calling with CK'/IK' bound to the access network.
	aaa := newElement(t, s, "aaa.epc.mnc070.mcc999.3gppnetwork.org", lodestarRealm, map[d.AppSpec][]uint32{{ID: d.AppSWx, Vendor: 10415}: {d.CmdRegistrationTermination, d.CmdPushProfile}})
	swa := aaa.send(t, d.AppSWx, d.CmdMultimediaAuth, lodestarRealm, d.UserName.Str("6999700000000001@nai.epc.mnc070.mcc999.3gppnetwork.org"),
		d.SIPNumberAuthItems.U32(1), d.SIPAuthDataItem.Group(d.SIPAuthenticationScheme.Str("EAP-AKA'")), d.ANID.Str("WLAN"), d.RATType.U32(0))
	it := swa.Find(d.SIPAuthDataItem)
	if it == nil {
		t.Fatalf("SWx MAA result %d", exp(swa))
	}
	sa = it.Child(d.SIPAuthenticate).Bytes()
	usimCheck(t, sa[:16], sa[16:], it.Child(d.SIPAuthorization).Bytes(), true)
	mm, _ := auth.NewMilenage(testK, testOPc, true)
	_, ck, ik, _ := mm.F2345(sa[:16])
	ckp, ikp := auth.CKIKPrime(ck, ik, "WLAN", sa[16:22])
	if !bytes.Equal(it.Child(d.ConfidentialityKey).Bytes(), ckp) || !bytes.Equal(it.Child(d.IntegrityKey).Bytes(), ikp) {
		t.Fatal("CK'/IK' do not match the TS 33.402 derivation")
	}
	sa2 := aaa.send(t, d.AppSWx, d.CmdServerAssignment, lodestarRealm, d.UserName.Str("6999700000000001@nai.epc.mnc070.mcc999.3gppnetwork.org"), d.ServerAssignmentType.U32(1))
	if sa2.Path(d.Non3GPPUserData, d.SubscriptionID, d.SubscriptionIDData).String() != "447700900001" {
		t.Fatal("Non-3GPP-User-Data missing MSISDN")
	}

	// HSS-initiated de-registration through the API reaches the S-CSCF.
	cl := login(t, s)
	req, _ := http.NewRequest(http.MethodPost, "http://"+s.HTTPAddr.String()+"/api/v1/subscribers/999700000000001/actions/ims-deregister", nil)
	req.Header.Set("X-HSS-CSRF", "1")
	if resp, err := cl.Do(req); err != nil || resp.StatusCode != 200 {
		t.Fatalf("ims-deregister: %v %v", err, resp)
	}
	select {
	case r := <-cscf.in:
		if r.Code != d.CmdRegistrationTermination || r.UserNameValue() != impi {
			t.Fatal("unexpected request at S-CSCF")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("S-CSCF did not receive Registration-Termination")
	}
}

func TestAPIMemberSeparation(t *testing.T) {
	s := startHSS(t)
	admin := login(t, s)
	post := func(cl *http.Client, path string, body any) int {
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest(http.MethodPost, "http://"+s.HTTPAddr.String()+path, bytes.NewReader(b))
		req.Header.Set("X-HSS-CSRF", "1")
		req.Header.Set("Content-Type", "application/json")
		resp, err := cl.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if c := post(admin, "/api/v1/users", map[string]any{"username": "valley-ops", "role": "operator", "member_id": "valley-mobile", "password": "valley-ops-password"}); c != 200 {
		t.Fatalf("create member user: %d", c)
	}
	valley := loginAs(t, s, "valley-ops", "valley-ops-password")
	var list struct {
		Items []map[string]any `json:"items"`
		Total int              `json:"total"`
	}
	getJSON(t, valley, s, "/api/v1/subscribers?limit=100", &list)
	if list.Total != 2 {
		t.Fatalf("member-scoped operator sees %d subscribers, want 2", list.Total)
	}
	for _, it := range list.Items {
		if it["member_id"] != "valley-mobile" {
			t.Fatal("member-scoped list leaked another member's subscriber")
		}
	}
	resp, _ := valley.Get("http://" + s.HTTPAddr.String() + "/api/v1/subscribers/999700000000001")
	if resp.StatusCode != 404 {
		t.Fatalf("cross-member read returned %d", resp.StatusCode)
	}
	// IMSI from another member's PLMN and MSISDN outside the member's ranges are rejected.
	if c := post(valley, "/api/v1/subscribers", map[string]any{"imsi": "999700000000099", "msisdn": "447700900099",
		"eps": map[string]any{"enabled": true, "apns": []string{"valley-internet"}}, "keys": map[string]any{"k": hex.EncodeToString(testK), "opc": hex.EncodeToString(testOPc)}}); c != 422 {
		t.Fatalf("foreign IMSI/MSISDN accepted with %d", c)
	}
	if c := post(valley, "/api/v1/subscribers", map[string]any{"imsi": "999710000000099", "msisdn": "447700900599",
		"eps": map[string]any{"enabled": true, "apns": []string{"valley-internet"}}, "keys": map[string]any{"k": hex.EncodeToString(testK), "op": "cdc202d5123e20f62b6d676ac72cb318"}}); c != 201 {
		t.Fatalf("valid member subscriber rejected with %d", c)
	}
	// OP was converted to OPc; the stored secret matches TS 35.207.
	sec, err := s.Core.Store.GetSecrets(context.Background(), "999710000000099")
	if err != nil || !bytes.Equal(sec.OP, testOPc) {
		t.Fatalf("OPc not derived from OP: %x %v", sec.OP, err)
	}
	// Members cannot activate roaming agreements themselves.
	if c := post(valley, "/api/v1/roaming", map[string]any{"home_member": "valley-mobile", "visited_member": "harbour-net", "status": "active",
		"services": map[string]bool{"data": true}}); c != 403 {
		t.Fatalf("member activated an agreement: %d", c)
	}
	if c := post(valley, "/api/v1/roaming", map[string]any{"home_member": "valley-mobile", "visited_member": "harbour-net", "status": "proposed",
		"services": map[string]bool{"data": true}}); c != 200 {
		t.Fatalf("member could not propose an agreement: %d", c)
	}
}

func login(t *testing.T, s *Server) *http.Client { return loginAs(t, s, "admin", adminPW) }

func loginAs(t *testing.T, s *Server, user, pw string) *http.Client {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	cl := &http.Client{Jar: jar, Timeout: 10 * time.Second}
	b, _ := json.Marshal(map[string]string{"username": user, "password": pw})
	resp, err := cl.Post("http://"+s.HTTPAddr.String()+"/api/v1/auth/login", "application/json", bytes.NewReader(b))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("login %s: %v %v", user, err, resp)
	}
	resp.Body.Close()
	return cl
}

func getJSON(t *testing.T, cl *http.Client, s *Server, path string, v any) {
	t.Helper()
	resp, err := cl.Get("http://" + s.HTTPAddr.String() + path)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("GET %s: %d %s", path, resp.StatusCode, b)
	}
	if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
		t.Fatal(err)
	}
}

func itoa(i int) string { return strconv.Itoa(i) }

// A UE without an ISIM registers with the barred IMSI-derived IMPU; that is
// allowed because its implicit set contains non-barred identities.
func TestTemporaryIMPURegistration(t *testing.T) {
	s := startHSS(t)
	const domain = "ims.mnc070.mcc999.3gppnetwork.org"
	cscf := newElement(t, s, "icscf.ims.mnc070.mcc999.3gppnetwork.org", domain,
		map[d.AppSpec][]uint32{{ID: d.AppCx, Vendor: 10415}: {d.CmdRegistrationTermination}})
	uaa := cscf.send(t, d.AppCx, d.CmdUserAuthorization, domain, d.UserName.Str("999700000000001@"+domain),
		d.PublicIdentity.Str("sip:999700000000001@"+domain), d.VisitedNetworkIdentifier.Str(domain))
	if c, _, _ := uaa.ResultCodes(); c != d.ExpFirstRegistration {
		t.Fatalf("temporary IMPU registration: %d", c)
	}
}

func TestSMSLocationAndGBA(t *testing.T) {
	s := startHSS(t)
	s6aApp := d.AppSpec{ID: d.AppS6a, Vendor: 10415}
	mme := newElement(t, s, "mme1.epc.mnc070.mcc999.3gppnetwork.org", lodestarRealm, map[d.AppSpec][]uint32{s6aApp: {d.CmdCancelLocation, d.CmdInsertSubscriberData}})
	gmsc := newElement(t, s, "smsc.epc.mnc070.mcc999.3gppnetwork.org", lodestarRealm, map[d.AppSpec][]uint32{{ID: d.AppS6c, Vendor: 10415}: {d.CmdAlertServiceCentre}})
	code := func(m *d.Message) uint32 { c, _, _ := m.ResultCodes(); return c }
	sc := d.SCAddress.Raw(core.EncodeTBCD("447700900999"))

	// SMS in MME: register during attach, then route MT SMS to the MME.
	a := mme.send(t, d.AppS6a, d.CmdUpdateLocation, lodestarRealm, d.UserName.Str("999700000000001"), d.RATType.U32(1004), d.ULRFlags.U32(1<<1),
		plmnAVP("999", "70"), d.SMSRegisterRequest.U32(0), d.MMENumberForMTSMS.Raw(core.EncodeTBCD("447700900909")))
	if a.U32(d.ULAFlags)&2 == 0 {
		t.Fatal("ULA did not confirm MME registration for SMS")
	}
	sra := gmsc.send(t, d.AppS6c, d.CmdSendRoutingInfoForSM, lodestarRealm, d.MSISDN.Raw(core.EncodeTBCD("447700900001")), sc, d.SMRPMTI.U32(0))
	if code(sra) != 2001 || sra.Path(d.ServingNode, d.MMEName).String() != "mme1.epc.mnc070.mcc999.3gppnetwork.org" ||
		core.DecodeTBCD(sra.Path(d.ServingNode, d.MMENumberForMTSMS).Bytes()) != "447700900909" {
		t.Fatalf("SRA = %d, serving node %q", code(sra), sra.Path(d.ServingNode, d.MMEName).String())
	}
	// Absent subscriber: message waiting data is stored, then the SMS-GMSC is alerted on attach.
	sra = gmsc.send(t, d.AppS6c, d.CmdSendRoutingInfoForSM, lodestarRealm, d.MSISDN.Raw(core.EncodeTBCD("447700900002")), sc, d.SMRPMTI.U32(0))
	if code(sra) != d.ExpErrorAbsentUser || sra.U32(d.MWDStatus)&2 == 0 {
		t.Fatalf("absent user SRA = %d MWD %d", code(sra), sra.U32(d.MWDStatus))
	}
	mme.send(t, d.AppS6a, d.CmdUpdateLocation, lodestarRealm, d.UserName.Str("999700000000002"), d.RATType.U32(1004), d.ULRFlags.U32(1<<1), plmnAVP("999", "70"))
	select {
	case alr := <-gmsc.in:
		if alr.Code != d.CmdAlertServiceCentre || core.DecodeTBCD(alr.Find(d.SCAddress).Bytes()) != "447700900999" ||
			alr.Path(d.UserIdentifier, d.UserName).String() != "999700000000002" {
			t.Fatal("unexpected Alert-Service-Centre content")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("SMS-GMSC was not alerted when the subscriber became reachable")
	}

	// SLh: GMLC finds the serving MME.
	gmlc := newElement(t, s, "gmlc.epc.mnc070.mcc999.3gppnetwork.org", lodestarRealm, map[d.AppSpec][]uint32{{ID: d.AppSLh, Vendor: 10415}: {d.CmdLCSRoutingInfo}})
	ria := gmlc.send(t, d.AppSLh, d.CmdLCSRoutingInfo, lodestarRealm, d.MSISDN.Raw(core.EncodeTBCD("447700900001")))
	if code(ria) != 2001 || ria.Path(d.ServingNode, d.MMEName).String() != "mme1.epc.mnc070.mcc999.3gppnetwork.org" || ria.UserNameValue() != "999700000000001" {
		t.Fatalf("RIA = %d", code(ria))
	}
	if c := code(gmlc.send(t, d.AppSLh, d.CmdLCSRoutingInfo, lodestarRealm, d.UserName.Str("999700000000003"))); c != d.ExpErrorAbsentUserLCS {
		t.Fatalf("RIA for detached subscriber = %d", c)
	}

	// Zh: GBA bootstrapping vector and GUSS; Valley has no GBA permission.
	const domain = "ims.mnc070.mcc999.3gppnetwork.org"
	bsf := newElement(t, s, "bsf.mnc070.mcc999.pub.3gppnetwork.org", domain, map[d.AppSpec][]uint32{{ID: d.AppZh, Vendor: 10415}: {d.CmdMultimediaAuth}})
	maa := bsf.send(t, d.AppZh, d.CmdMultimediaAuth, domain, d.UserName.Str("999700000000001@"+domain), d.SIPNumberAuthItems.U32(1),
		d.SIPAuthDataItem.Group(d.SIPAuthenticationScheme.Str("Digest-AKAv1-MD5")))
	it := maa.Find(d.SIPAuthDataItem)
	if code(maa) != 2001 || it == nil || !strings.Contains(string(maa.Find(d.GBAUserSecSettings).Bytes()), "<guss") {
		t.Fatalf("Zh MAA = %d", code(maa))
	}
	sa := it.Child(d.SIPAuthenticate).Bytes()
	usimCheck(t, sa[:16], sa[16:], it.Child(d.SIPAuthorization).Bytes(), false)
	if c := code(bsf.send(t, d.AppZh, d.CmdMultimediaAuth, domain, d.UserName.Str("999710000000002@ims.mnc071.mcc999.3gppnetwork.org"),
		d.SIPNumberAuthItems.U32(1), d.SIPAuthDataItem.Group(d.SIPAuthenticationScheme.Str("Digest-AKAv1-MD5")))); c != d.ExpErrorNotAuthorized {
		t.Fatalf("GBA without member permission = %d", c)
	}
}
