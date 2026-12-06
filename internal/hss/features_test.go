package hss

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/auth"
	"lodestarnetworks.co.uk/hyperion/internal/config"
	d "lodestarnetworks.co.uk/hyperion/internal/diameter"
	"lodestarnetworks.co.uk/hyperion/internal/events"
	"lodestarnetworks.co.uk/hyperion/internal/gsup"
	"lodestarnetworks.co.uk/hyperion/internal/model"
	"lodestarnetworks.co.uk/hyperion/internal/store"
)

var (
	smsSubmitTPDU, _  = hex.DecodeString("01070c91447700090020000002e834")
	smsDeliverTPDU, _ = hex.DecodeString("040c91447700090010" + "0000" + "62213021430000" + "02e834")
)

func nameIE(n string) []byte { return append([]byte(n), 0) }

func ieStr(m *gsup.Message, tag byte) string { return strings.TrimRight(string(m.Get(tag)), "\x00") }

func ssReq(imsi string, typ byte, sid, state byte, comp []byte) *gsup.Message {
	return req(typ, imsi, gsup.IE{Tag: gsup.IESessionID, Value: []byte{0, 0, 0, sid}},
		gsup.IE{Tag: gsup.IESessionState, Value: []byte{state}}, gsup.IE{Tag: gsup.IESSInfo, Value: comp})
}

func component(t *testing.T, m *gsup.Message) gsup.Component {
	t.Helper()
	comps, err := gsup.ParseComponents(m.Get(gsup.IESSInfo))
	if err != nil || len(comps) == 0 {
		t.Fatalf("no component in %s: %v", gsup.MsgName(m.Type), err)
	}
	return comps[0]
}

func waitEvents(t *testing.T, s *Server, imsi string, want ...string) []model.Event {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		evs, err := s.Core.Store.Events(context.Background(), store.EventFilter{IMSI: imsi, Limit: 500})
		if err != nil {
			t.Fatal(err)
		}
		missing := ""
		for _, w := range want {
			if !slices.ContainsFunc(evs, func(e model.Event) bool { return e.Type == w }) {
				missing = w
				break
			}
		}
		if missing == "" {
			return evs
		}
		if time.Now().After(deadline) {
			var got []string
			for _, e := range evs {
				got = append(got, e.Type)
			}
			t.Fatalf("activity log for %s lacks %s: %v", imsi, missing, got)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestGSUPUSSDSMSAndRouting(t *testing.T) {
	var appCalls atomic.Int32
	var badSig atomic.Bool
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ts, _ := strconv.ParseInt(r.Header.Get("X-Hyperion-Timestamp"), 10, 64)
		if r.Header.Get("X-Hyperion-Signature") != gsup.Sign("app-secret", ts, body) {
			badSig.Store(true)
		}
		var in gsup.USSDAppRequest
		_ = json.Unmarshal(body, &in)
		appCalls.Add(1)
		switch {
		case in.State == "begin" && in.Code == "*123#":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"text":"1 Balance\n2 Exit","end":false}`))
		case in.State == "continue" && in.Input == "1":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("END Balance for +" + in.MSISDN + " is 5 GBP"))
		default:
			w.WriteHeader(400)
		}
	}))
	defer app.Close()
	s := startHSSWith(t, func(c *config.Config) {
		c.GSUP.Enabled, c.GSUP.Listen = true, "127.0.0.1:0"
		c.GSUP.SMSCRoutes = []config.SMSCRoute{{Prefix: "4477009009", Unit: "SMSC-1"}}
		c.GSUP.DefaultSMSC = "SMSC-1"
	})
	ctx := context.Background()
	const imsi = "999700000000001"
	sub, _ := s.Core.Store.Subscriber(ctx, imsi)
	sub.EPS.NetworkAccessMode = "packet_and_circuit"
	if err := s.Core.Store.Put(ctx, sub); err != nil {
		t.Fatal(err)
	}
	for _, r := range []*model.USSDRoute{
		{ID: "own-number", Prefix: "*#100#", Action: model.USSDInternal, Handler: "own-msisdn", Enabled: true},
		{ID: "balance", MemberID: "lodestar", Prefix: "*123", Action: model.USSDHTTP, URL: app.URL, Secret: "app-secret", Enabled: true},
		{ID: "other-member", MemberID: "valley-mobile", Prefix: "*1", Action: model.USSDInternal, Handler: "echo", Enabled: true},
		{ID: "partner", Prefix: "*55", Action: model.USSDEUSE, EUSE: "EUSE-1", Enabled: true},
	} {
		if err := s.Core.Store.Put(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	addr := s.GSUPAddr.String()
	msc := dialIPA(t, addr, "MSC-A", true)
	mscB := dialIPA(t, addr, "MSC-B", true)
	smsc := dialIPA(t, addr, "SMSC-1", false)
	euse := dialIPA(t, addr, "EUSE-1", false)

	// Built-in handler: *#100# answers with the subscriber's number.
	msc.send(ssReq(imsi, gsup.MsgProcSSReq, 1, gsup.SessionBegin, gsup.USSDInvoke(1, gsup.OpProcessUSSRequest, "*#100#")))
	r := msc.expect(gsup.MsgProcSSRes)
	if c := component(t, r); c.Type != gsup.CompReturnResult || c.InvokeID != 1 || c.Text() != "Your number is +447700900001" ||
		!bytes.Equal(r.Get(gsup.IESessionState), []byte{gsup.SessionEnd}) || !bytes.Equal(r.Get(gsup.IESessionID), []byte{0, 0, 0, 1}) {
		t.Fatalf("own number answer = %+v", c)
	}

	// A code nobody serves gets unexpectedDataValue; another member's route does not apply.
	msc.send(ssReq(imsi, gsup.MsgProcSSReq, 2, gsup.SessionBegin, gsup.USSDInvoke(1, gsup.OpProcessUSSRequest, "*1999#")))
	if c := component(t, msc.expect(gsup.MsgProcSSRes)); c.Type != gsup.CompReturnError || c.ErrorCode != gsup.ErrUnexpectedDataValue {
		t.Fatalf("unrouted code = %+v", c)
	}

	// HTTP application with a menu dialogue.
	msc.send(ssReq(imsi, gsup.MsgProcSSReq, 3, gsup.SessionBegin, gsup.USSDInvoke(4, gsup.OpProcessUSSRequest, "*123#")))
	menu := msc.expect(gsup.MsgProcSSReq)
	mc := component(t, menu)
	if mc.Type != gsup.CompInvoke || mc.OpCode != gsup.OpUSSRequest || mc.Text() != "1 Balance\n2 Exit" ||
		!bytes.Equal(menu.Get(gsup.IESessionState), []byte{gsup.SessionContinue}) {
		t.Fatalf("menu = %+v", mc)
	}
	msc.send(ssReq(imsi, gsup.MsgProcSSReq, 3, gsup.SessionContinue, gsup.USSDResult(mc.InvokeID, gsup.OpUSSRequest, "1")))
	if c := component(t, msc.expect(gsup.MsgProcSSRes)); c.InvokeID != 4 || c.OpCode != gsup.OpProcessUSSRequest || c.Text() != "Balance for +447700900001 is 5 GBP" {
		t.Fatalf("final answer = %+v %q", c, c.Text())
	}
	if badSig.Load() || appCalls.Load() != 2 {
		t.Fatalf("application calls = %d, bad signature = %v", appCalls.Load(), badSig.Load())
	}

	// External USSD entity connected over GSUP.
	msc.send(ssReq(imsi, gsup.MsgProcSSReq, 4, gsup.SessionBegin, gsup.USSDInvoke(1, gsup.OpProcessUSSRequest, "*55#")))
	if c := component(t, euse.expect(gsup.MsgProcSSReq)); c.Text() != "*55#" {
		t.Fatalf("EUSE got %q", c.Text())
	}
	euse.send(ssReq(imsi, gsup.MsgProcSSRes, 4, gsup.SessionEnd, gsup.USSDResult(1, gsup.OpProcessUSSRequest, "Partner service")))
	if c := component(t, msc.expect(gsup.MsgProcSSRes)); c.Text() != "Partner service" {
		t.Fatalf("relayed EUSE answer = %q", c.Text())
	}

	// Register the subscriber at MSC-A for circuit-switched service.
	cs := gsup.IE{Tag: gsup.IECNDomain, Value: []byte{gsup.DomainCS}}
	msc.send(req(gsup.MsgUpdateLocationReq, imsi, cs))
	msc.expect(gsup.MsgUpdateLocationRes)

	// Mobile originated SMS goes to the SMSC chosen by address and back.
	mr := func(v byte) gsup.IE { return gsup.IE{Tag: gsup.IESMRPMR, Value: []byte{v}} }
	msc.send(req(gsup.MsgMOForwardSMReq, imsi, mr(7), gsup.IE{Tag: gsup.IESMRPDA, Value: gsup.EncodeODA(gsup.ODASMSC, "447700900999")},
		gsup.IE{Tag: gsup.IESMRPOA, Value: gsup.EncodeODA(gsup.ODAMSISDN, "447700900001")}, gsup.IE{Tag: gsup.IESMRPUI, Value: smsSubmitTPDU}))
	mo := smsc.expect(gsup.MsgMOForwardSMReq)
	if ieStr(mo, gsup.IESourceName) != "MSC-A" || !bytes.Equal(mo.Get(gsup.IESMRPUI), smsSubmitTPDU) {
		t.Fatalf("MO at SMSC = %+v", mo.IEs)
	}
	smsc.send(req(gsup.MsgMOForwardSMRes, imsi, mr(7), gsup.IE{Tag: gsup.IESourceName, Value: nameIE("SMSC-1")},
		gsup.IE{Tag: gsup.IEDestName, Value: nameIE("MSC-A")}))
	msc.expect(gsup.MsgMOForwardSMRes)

	// Mobile terminated SMS reaches the serving MSC; its plain answer returns to the SMSC.
	mt := func(ref byte) *gsup.Message {
		return req(gsup.MsgMTForwardSMReq, imsi, mr(ref), gsup.IE{Tag: gsup.IESMRPDA, Value: gsup.EncodeODA(gsup.ODAIMSI, imsi)},
			gsup.IE{Tag: gsup.IESMRPOA, Value: gsup.EncodeODA(gsup.ODASMSC, "447700900999")}, gsup.IE{Tag: gsup.IESMRPUI, Value: smsDeliverTPDU})
	}
	smsc.send(mt(3))
	if got := msc.expect(gsup.MsgMTForwardSMReq); ieStr(got, gsup.IESourceName) != "SMSC-1" {
		t.Fatalf("MT at MSC = %+v", got.IEs)
	}
	msc.send(req(gsup.MsgMTForwardSMRes, imsi, mr(3)))
	smsc.expect(gsup.MsgMTForwardSMRes)

	// Absent subscriber: the SMSC is told, message waiting data is kept, and
	// the next location update alerts the SMSC with READY-FOR-SM.
	msc.send(req(gsup.MsgPurgeMSReq, imsi, cs))
	msc.expect(gsup.MsgPurgeMSRes)
	smsc.send(mt(4))
	if e := smsc.expect(gsup.MsgMTForwardSMErr); !bytes.Equal(e.Get(gsup.IESMRPCause), []byte{gsup.RPDestinationOutOfOrder}) {
		t.Fatalf("absent cause = %x", e.Get(gsup.IESMRPCause))
	}
	waitState(t, s, imsi, func(st *model.EPSState) bool {
		return st.MNRF && slices.ContainsFunc(st.MWD, func(m model.MWDEntry) bool { return m.Host == "gsup:SMSC-1" })
	})
	msc.send(req(gsup.MsgUpdateLocationReq, imsi, cs))
	msc.expect(gsup.MsgUpdateLocationRes)
	if a := smsc.expect(gsup.MsgReadyForSMReq); !bytes.Equal(a.Get(gsup.IESMAlertReason), []byte{1}) {
		t.Fatalf("alert reason = %x", a.Get(gsup.IESMAlertReason))
	}
	waitState(t, s, imsi, func(st *model.EPSState) bool { return len(st.MWD) == 0 && !st.MNRF })

	// Memory available from the handset reaches the SMSC.
	msc.send(req(gsup.MsgReadyForSMReq, imsi, mr(9), gsup.IE{Tag: gsup.IESMAlertReason, Value: []byte{2}}))
	msc.expect(gsup.MsgReadyForSMRes)
	if a := smsc.expect(gsup.MsgReadyForSMReq); !bytes.Equal(a.Get(gsup.IESMAlertReason), []byte{2}) {
		t.Fatalf("memory available reason = %x", a.Get(gsup.IESMAlertReason))
	}

	// Barred subscribers cannot send.
	sub, _ = s.Core.Store.Subscriber(ctx, imsi)
	sub.SMS.MOBarred = true
	_ = s.Core.Store.Put(ctx, sub)
	msc.send(req(gsup.MsgMOForwardSMReq, imsi, mr(8), gsup.IE{Tag: gsup.IESMRPDA, Value: gsup.EncodeODA(gsup.ODASMSC, "447700900999")}))
	if e := msc.expect(gsup.MsgMOForwardSMErr); !bytes.Equal(e.Get(gsup.IESMRPCause), []byte{gsup.RPBarred}) {
		t.Fatalf("barred cause = %x", e.Get(gsup.IESMRPCause))
	}

	// Inter-MSC handover messages are routed by Destination Name.
	class := gsup.IE{Tag: gsup.IEMessageClass, Value: []byte{gsup.ClassInterMSC}}
	apdu := gsup.IE{Tag: gsup.IEANAPDU, Value: []byte{0x01, 0x00, 0x02}}
	msc.send(req(gsup.MsgEPrepareHandoverReq, imsi, class, apdu, gsup.IE{Tag: gsup.IESourceName, Value: nameIE("MSC-A")},
		gsup.IE{Tag: gsup.IEDestName, Value: nameIE("MSC-B")}))
	if ho := mscB.expect(gsup.MsgEPrepareHandoverReq); ieStr(ho, gsup.IESourceName) != "MSC-A" || !bytes.Equal(ho.Get(gsup.IEANAPDU), apdu.Value) {
		t.Fatalf("handover at MSC-B = %+v", ho.IEs)
	}
	mscB.send(req(gsup.MsgEPrepareHandoverReq+2, imsi, class, gsup.IE{Tag: gsup.IESourceName, Value: nameIE("MSC-B")},
		gsup.IE{Tag: gsup.IEDestName, Value: nameIE("MSC-A")}))
	msc.expect(gsup.MsgEPrepareHandoverReq + 2)
	msc.send(req(gsup.MsgEPrepareHandoverReq, imsi, class, gsup.IE{Tag: gsup.IESourceName, Value: nameIE("MSC-A")},
		gsup.IE{Tag: gsup.IEDestName, Value: nameIE("MSC-X")}))
	if e := msc.expect(gsup.MsgERoutingError); ieStr(e, gsup.IEDestName) != "MSC-A" {
		t.Fatalf("routing error = %+v", e.IEs)
	}
	// A client may not claim another client's name.
	msc.send(req(gsup.MsgEPrepareHandoverReq, imsi, class, gsup.IE{Tag: gsup.IESourceName, Value: nameIE("MSC-B")},
		gsup.IE{Tag: gsup.IEDestName, Value: nameIE("MSC-B")}))
	msc.expect(gsup.MsgERoutingError)

	waitEvents(t, s, imsi, "ussd", "sms.mo", "sms.mt", "location.update")
}

func TestAutoProvisionWebhooksAndActivity(t *testing.T) {
	type hit struct {
		typ string
		ok  bool
		env events.Envelope
	}
	hits := make(chan hit, 64)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ts, _ := strconv.ParseInt(r.Header.Get("X-Hyperion-Timestamp"), 10, 64)
		var env events.Envelope
		_ = json.Unmarshal(body, &env)
		hits <- hit{typ: r.Header.Get("X-Hyperion-Event"), ok: r.Header.Get("X-Hyperion-Signature") == events.Sign("hook-secret", ts, body), env: env}
	}))
	defer receiver.Close()
	s := startHSSWith(t, func(c *config.Config) { c.GSUP.Enabled, c.GSUP.Listen = true, "127.0.0.1:0" })
	ctx := context.Background()
	cl := login(t, s)

	hook := `{"id":"ops","name":"Operations","url":"` + receiver.URL + `","secret":"hook-secret","enabled":true,
		"events":["subscriber.provisioned","auth","location.update","device.change"]}`
	apiDo(t, cl, s, "POST", "/api/v1/webhooks", strings.NewReader(hook), 200)
	var got model.Webhook
	getJSON(t, cl, s, "/api/v1/webhooks/ops", &got)
	if got.Secret != "" || !got.SecretSet {
		t.Fatalf("webhook secret is not write-only: %+v", got)
	}
	// Saving without a secret keeps the stored one.
	apiDo(t, cl, s, "PUT", "/api/v1/webhooks/ops", strings.NewReader(strings.Replace(hook, `"secret":"hook-secret",`, "", 1)), 200)
	if h, _ := store.Get[model.Webhook](ctx, s.Core.Store, "ops"); h.Secret != "hook-secret" {
		t.Fatal("secret lost on update")
	}

	// Auto-provisioning for SIMs in the inventory.
	mem, _ := s.Core.Policy.Member(ctx, "lodestar")
	mem.AutoProvision = model.AutoProvision{Enabled: true, APNs: []string{"lodestar-internet"}, CircuitSwitched: true, SMS: true, AllocateMSISDN: true}
	if err := s.Core.Store.Put(ctx, mem); err != nil {
		t.Fatal(err)
	}
	s.Core.Policy.Invalidate()
	const imsi = "999700000000077"
	if err := s.Core.Store.Put(ctx, &model.SIMCard{IMSI: imsi, ICCID: "8999700000000000777", MemberID: "lodestar", Algorithm: "milenage", AMF: "8000", OPType: "opc"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Core.Store.PutSecrets(ctx, "lodestar", &model.Secrets{IMSI: imsi, K: testK, OP: testOPc}); err != nil {
		t.Fatal(err)
	}

	// Live stream for the new subscriber.
	sreq, _ := http.NewRequest("GET", "http://"+s.HTTPAddr.String()+"/api/v1/events/stream", nil)
	stream, err := cl.Do(sreq)
	if err != nil || stream.StatusCode != 200 || !strings.HasPrefix(stream.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("event stream: %v %v", err, stream)
	}
	defer stream.Body.Close()
	lines := make(chan string, 256)
	go func() {
		sc := bufio.NewScanner(stream.Body)
		for sc.Scan() {
			lines <- sc.Text()
		}
	}()

	msc := dialIPA(t, s.GSUPAddr.String(), "MSC-A", true)
	cs := gsup.IE{Tag: gsup.IECNDomain, Value: []byte{gsup.DomainCS}}
	msc.send(req(gsup.MsgSendAuthInfoReq, imsi, cs))
	sai := msc.expect(gsup.MsgSendAuthInfoRes)
	q := tuples(t, sai)[0]
	usimCheck(t, ieOf(q, gsup.IERAND), ieOf(q, gsup.IEAUTN), ieOf(q, gsup.IERES), false)
	sub, err := s.Core.Store.Subscriber(ctx, imsi)
	if err != nil {
		t.Fatal("SIM was not provisioned on first authentication")
	}
	if sub.MSISDN != "447700900000" || sub.EPS.NetworkAccessMode != "packet_and_circuit" || sub.ICCID != "8999700000000000777" || !sub.SMS.Enabled {
		t.Fatalf("provisioned subscriber = %+v", sub)
	}
	msc.send(req(gsup.MsgUpdateLocationReq, imsi, cs))
	msc.expect(gsup.MsgUpdateLocationRes)

	// A card that is not in the inventory is still unknown.
	msc.send(req(gsup.MsgSendAuthInfoReq, "999700000000078", cs))
	if e := msc.expect(gsup.MsgSendAuthInfoErr); !bytes.Equal(e.Get(gsup.IECause), []byte{gsup.CauseIMSIUnknown}) {
		t.Fatalf("unknown SIM cause = %x", e.Get(gsup.IECause))
	}

	// Device change: a second handset for the same SIM.
	for _, imei := range []string{"00101005000001", "49015420323751"} {
		msc.send(req(gsup.MsgCheckIMEIReq, imsi, gsup.IE{Tag: gsup.IEIMEI, Value: gsup.EncodeLVBCD(imei)}))
		msc.expect(gsup.MsgCheckIMEIRes)
	}

	seen := map[string]bool{}
	deadline := time.After(8 * time.Second)
	for len(seen) < 4 {
		select {
		case h := <-hits:
			if !h.ok {
				t.Fatalf("bad webhook signature for %s", h.typ)
			}
			if h.env.Event.IMSI == imsi {
				seen[h.typ] = true
			}
		case <-deadline:
			t.Fatalf("webhook events received: %v", seen)
		}
	}

	evs := waitEvents(t, s, imsi, "subscriber.provisioned", "auth", "location.update", "device.change")
	for _, e := range evs {
		if e.Type == "device.change" && (e.Data["previous"] != "00101005000001" || e.MemberID != "lodestar") {
			t.Fatalf("device change event = %+v", e)
		}
	}
	var list struct{ Items []model.Event }
	getJSON(t, cl, s, "/api/v1/subscribers/"+imsi+"/events", &list)
	if len(list.Items) < 4 {
		t.Fatalf("API activity log = %+v", list.Items)
	}

	sawAuth := false
	timeout := time.After(5 * time.Second)
	for !sawAuth {
		select {
		case l := <-lines:
			sawAuth = l == "event: auth"
		case <-timeout:
			t.Fatal("live stream carried no auth event")
		}
	}

	var del events.Delivery
	if err := json.Unmarshal(apiDo(t, cl, s, "POST", "/api/v1/webhooks/ops/test", nil, 200), &del); err != nil || del.Status != 200 {
		t.Fatalf("test delivery = %+v %v", del, err)
	}
}

func TestPCRFFairUsage(t *testing.T) {
	s := startHSSWith(t, func(c *config.Config) { c.PCRF.Enabled = true })
	ctx := context.Background()
	gx := d.AppSpec{ID: d.AppGx, Vendor: d.Vendor3GPP}
	pgw := newElement(t, s, "pgw01.epc.mnc070.mcc999.3gppnetwork.org", lodestarRealm, map[d.AppSpec][]uint32{gx: {d.CmdReAuth}})
	const imsi = "999700000000002"
	pol := &model.UsagePolicy{ID: "fair", MemberID: "lodestar", Name: "Fair use", Period: model.PeriodMonthly, ResetDay: 1,
		QuotaBytes: 100 << 20, ThrottleUL: 256_000, ThrottleDL: 512_000, Enabled: true}
	if err := s.Core.Store.Put(ctx, pol); err != nil {
		t.Fatal(err)
	}
	sub, _ := s.Core.Store.Subscriber(ctx, imsi)
	sub.UsagePolicy = "fair"
	_ = s.Core.Store.Put(ctx, sub)
	key := "hyperion-fair"
	report := func(octets uint64) *d.AVP {
		return d.UsageMonitoringInformation.Group(d.MonitoringKey.Str(key), d.UsedServiceUnit.Group(d.CCTotalOctets.U64(octets)))
	}
	threshold := func(m *d.Message) uint64 {
		umi := m.Find(d.UsageMonitoringInformation)
		if umi == nil {
			return 0
		}
		if umi.Child(d.MonitoringKey).String() != key || umi.Child(d.UsageMonitoringLevel).Uint32() != 0 {
			t.Fatalf("usage monitoring = %v", umi)
		}
		return umi.Child(d.GrantedServiceUnit).Child(d.CCTotalOctets).Uint64()
	}
	ambrDL := func(m *d.Message) uint32 { return m.Find(d.QoSInformation).Child(d.APNAggregateMaxBitrateDL).Uint32() }

	a := sessSend(t, pgw, d.AppGx, d.CmdCreditControl, "pgw01;fair;1", ccr(1, 0, imsi, "internet", "10.45.1.2")...)
	if result(a) != d.ResultSuccess || threshold(a) != 5<<20 || a.Find(d.EventTrigger).Uint32() != 33 || ambrDL(a) != 300_000_000 {
		t.Fatalf("CCA-I = %v", a)
	}
	upd := func(sid string, n uint32, octets uint64) *d.Message {
		return sessSend(t, pgw, d.AppGx, d.CmdCreditControl, sid, append(ccr(2, n, imsi, "", ""), d.EventTrigger.U32(33), report(octets))...)
	}
	if a = upd("pgw01;fair;1", 1, 60<<20); threshold(a) != 5<<20 || a.Find(d.QoSInformation) != nil {
		t.Fatalf("CCA-U under quota = %v", a)
	}
	var st struct {
		Used      uint64 `json:"used"`
		Exhausted bool   `json:"exhausted"`
	}
	cl := login(t, s)
	getJSON(t, cl, s, "/api/v1/subscribers/"+imsi+"/usage", &st)
	if st.Used != 60<<20 || st.Exhausted {
		t.Fatalf("usage = %+v", st)
	}
	// Crossing the allowance throttles the session.
	if a = upd("pgw01;fair;1", 2, 45<<20); threshold(a) != 0 || ambrDL(a) != 512_000 {
		t.Fatalf("CCA-U over quota = %v", a)
	}
	if sess, _ := store.Get[model.PolicySession](ctx, s.Core.Store, "pgw01;fair;1"); !sess.Throttled {
		t.Fatal("session not marked throttled")
	}
	// A new session starts throttled.
	a = sessSend(t, pgw, d.AppGx, d.CmdCreditControl, "pgw01;fair;2", ccr(1, 0, imsi, "internet", "10.45.1.3")...)
	if result(a) != d.ResultSuccess || ambrDL(a) != 512_000 || a.Find(d.UsageMonitoringInformation) != nil {
		t.Fatalf("throttled CCA-I = %v", a)
	}
	waitEvents(t, s, imsi, "usage.exhausted", "policy.session.start")

	// Resetting the allowance restores both sessions over RAR.
	var res struct {
		Restored int `json:"restored_sessions"`
	}
	if err := json.Unmarshal(apiDo(t, cl, s, "POST", "/api/v1/subscribers/"+imsi+"/usage/reset", nil, 200), &res); err != nil || res.Restored != 2 {
		t.Fatalf("reset = %+v %v", res, err)
	}
	for range 2 {
		rar := expectReq(t, pgw, d.CmdReAuth)
		if ambrDL(rar) != 300_000_000 || threshold(rar) == 0 {
			t.Fatalf("restoring RAR = %v", rar)
		}
	}

	// A blocking policy refuses new sessions once the allowance is used.
	pol.Block = true
	_ = s.Core.Store.Put(ctx, pol)
	upd("pgw01;fair;1", 3, 200<<20)
	if a = sessSend(t, pgw, d.AppGx, d.CmdCreditControl, "pgw01;fair;3", ccr(1, 0, imsi, "internet", "10.45.1.4")...); result(a) != d.ResultAuthorizationRejected {
		t.Fatalf("blocked CCA-I result = %d", result(a))
	}
	if rar := expectReq(t, pgw, d.CmdReAuth); rar.Find(d.SessionReleaseCause) == nil {
		t.Fatalf("blocking policy did not release the session: %v", rar)
	}
}

func TestPCSCFRestoration(t *testing.T) {
	s := startHSS(t)
	const domain = "ims.mnc070.mcc999.3gppnetwork.org"
	const imsi = "999700000000001"
	impi, impu := imsi+"@"+domain, "sip:+447700900001@"+domain
	mme := newElement(t, s, "mme01.epc.mnc070.mcc999.3gppnetwork.org", lodestarRealm,
		map[d.AppSpec][]uint32{{ID: d.AppS6a, Vendor: d.Vendor3GPP}: {d.CmdInsertSubscriberData}})
	if a := ulr(t, mme, imsi, "999", "70"); result(a) != d.ResultSuccess {
		t.Fatalf("ULA = %d", result(a))
	}
	cscf := newElement(t, s, "scscf.ims.mnc070.mcc999.3gppnetwork.org", domain,
		map[d.AppSpec][]uint32{{ID: d.AppCx, Vendor: d.Vendor3GPP}: {d.CmdRegistrationTermination, d.CmdPushProfile}})
	server := "sip:scscf.ims.mnc070.mcc999.3gppnetwork.org:6060"
	sar := func(sat uint32, extra ...*d.AVP) *d.Message {
		return cscf.send(t, d.AppCx, d.CmdServerAssignment, domain, append([]*d.AVP{d.UserName.Str(impi), d.PublicIdentity.Str(impu),
			d.ServerName.Str(server), d.ServerAssignmentType.U32(sat), d.UserDataAlreadyAvailable.U32(1)}, extra...)...)
	}
	if a := sar(1); result(a) != d.ResultSuccess {
		t.Fatalf("registration SAA = %d", result(a))
	}
	// The S-CSCF finds the P-CSCF dead and asks for restoration.
	if a := sar(0, d.SARFlags.U32(1)); result(a) != d.ResultSuccess {
		t.Fatalf("restoration SAA = %d", result(a))
	}
	idr := expectReq(t, mme, d.CmdInsertSubscriberData)
	if idr.U32(d.IDRFlags) != 1<<8 || idr.UserNameValue() != imsi {
		t.Fatalf("IDR flags = %d", idr.U32(d.IDRFlags))
	}
	waitEvents(t, s, imsi, "pcscf.restoration")

	// Operators can trigger it from the API too.
	cl := login(t, s)
	apiDo(t, cl, s, "POST", "/api/v1/subscribers/"+imsi+"/actions/pcscf-restore", strings.NewReader(`{}`), 200)
	if idr := expectReq(t, mme, d.CmdInsertSubscriberData); idr.U32(d.IDRFlags) != 1<<8 {
		t.Fatalf("API IDR flags = %d", idr.U32(d.IDRFlags))
	}
}

func TestAUSFAnd5GEIR(t *testing.T) {
	nrf := newSBIPeer(t, http.StatusNoContent)
	s := startHSSWith(t, func(c *config.Config) {
		c.FiveG.UDM = config.UDM{Enabled: true, Listen: "127.0.0.1:0", NRF: nrf.srv.URL, APIRoot: "http://127.0.0.1:7777",
			Heartbeat: config.Duration{Duration: time.Second}, AUSF: true, EIR: true}
	})
	base := "http://" + s.UDMAddr.String()
	cl := h2c()
	const imsi, snn = "999700000000001", "5G:mnc070.mcc999.3gppnetwork.org"

	// The UDM, AUSF and 5G-EIR register as separate NFs with SUPI ranges.
	profiles := map[string]sbiCall{}
	for len(profiles) < 3 {
		reg := nrf.wait(t, http.MethodPut, "/nnrf-nfm/v1/nf-instances/")
		profiles[reg.Body["nfType"].(string)] = reg
	}
	if !strings.Contains(string(profiles["UDM"].Raw), `{"end":"999709999999999","start":"999700000000000"}`) ||
		!strings.Contains(string(profiles["UDM"].Raw), `{"end":"447700900499","start":"447700900000"}`) ||
		!strings.Contains(string(profiles["AUSF"].Raw), `"ausfInfo":{"supiRanges"`) ||
		!strings.Contains(string(profiles["5G_EIR"].Raw), `"serviceName":"n5g-eir-eic"`) {
		t.Fatalf("NF profiles:\n%s\n%s\n%s", profiles["UDM"].Raw, profiles["AUSF"].Raw, profiles["5G_EIR"].Raw)
	}
	if profiles["UDM"].Body["nfInstanceId"] == profiles["AUSF"].Body["nfInstanceId"] {
		t.Fatal("AUSF shares the UDM instance id")
	}

	// 5G-AKA through the built-in AUSF, checked from the UE's side.
	start := func() (map[string]any, []byte, []byte) {
		res, _ := sbi(t, cl, http.MethodPost, base+"/nausf-auth/v1/ue-authentications",
			map[string]any{"supiOrSuci": "imsi-" + imsi, "servingNetworkName": snn}, http.StatusCreated)
		data := res["5gAuthData"].(map[string]any)
		return res, unhex(t, data["rand"]), unhex(t, data["autn"])
	}
	confirmURL := func(res map[string]any) string {
		href := res["_links"].(map[string]any)["5g-aka"].(map[string]any)["href"].(string)
		return base + strings.TrimPrefix(href, "http://127.0.0.1:7777")
	}
	res, randV, autn := start()
	m, _ := auth.NewMilenage(testK, testOPc, true)
	xres, ck, ik, _ := m.F2345(randV)
	usimCheck(t, randV, autn, xres, true)
	resStar := auth.XRESStar(ck, ik, snn, randV, xres)
	if res["authType"] != "5G_AKA" || !bytes.Equal(unhex(t, res["5gAuthData"].(map[string]any)["hxresStar"]), auth.HXRESStar(randV, resStar)) {
		t.Fatalf("UEAuthenticationCtx = %v", res)
	}
	conf, _ := sbi(t, cl, http.MethodPut, confirmURL(res), map[string]string{"resStar": hex.EncodeToString(resStar)}, http.StatusOK)
	if conf["authResult"] != "AUTHENTICATION_SUCCESS" || conf["supi"] != "imsi-"+imsi ||
		!bytes.Equal(unhex(t, conf["kseaf"]), auth.KSEAF(auth.KAUSF(ck, ik, snn, autn[:6]), snn)) {
		t.Fatalf("confirmation = %v", conf)
	}
	// A wrong RES* fails, and contexts are single use.
	res, _, _ = start()
	bad, _ := sbi(t, cl, http.MethodPut, confirmURL(res), map[string]string{"resStar": hex.EncodeToString(make([]byte, 16))}, http.StatusOK)
	if bad["authResult"] != "AUTHENTICATION_FAILURE" || bad["kseaf"] != nil {
		t.Fatalf("wrong RES* = %v", bad)
	}
	sbi(t, cl, http.MethodPut, confirmURL(res), map[string]string{"resStar": hex.EncodeToString(resStar)}, http.StatusNotFound)
	// Serving networks outside the federation's agreements are refused.
	sbi(t, cl, http.MethodPost, base+"/nausf-auth/v1/ue-authentications",
		map[string]any{"supiOrSuci": "imsi-" + imsi, "servingNetworkName": "5G:mnc001.mcc001.3gppnetwork.org"}, http.StatusForbidden)

	// 5G-EIR: the demo blocks TAC 00101005.
	st, _ := sbi(t, cl, http.MethodGet, base+"/n5g-eir-eic/v1/equipment-status?pei=imei-001010050000015&supi=imsi-"+imsi, nil, http.StatusOK)
	if st["status"] != "BLACKLISTED" {
		t.Fatalf("blocked device = %v", st)
	}
	st, _ = sbi(t, cl, http.MethodGet, base+"/n5g-eir-eic/v1/equipment-status?pei=imeisv-4901542032375101", nil, http.StatusOK)
	if st["status"] != "WHITELISTED" {
		t.Fatalf("clean device = %v", st)
	}
	sbi(t, cl, http.MethodGet, base+"/n5g-eir-eic/v1/equipment-status?pei=mac-0011", nil, http.StatusBadRequest)
}

func TestIMSWildcardPSIAndDSAI(t *testing.T) {
	s := startHSS(t)
	ctx := context.Background()
	const domain = "ims.mnc070.mcc999.3gppnetwork.org"
	confAS := "sip:conf." + domain
	mem, _ := s.Core.Policy.Member(ctx, "lodestar")
	svc := &model.Subscriber{IMSI: "999700000000090", MemberID: "lodestar", Status: "active", Label: "Conference service",
		IMS: model.IMSProfile{Enabled: true, IMPI: "conference@" + domain, ServiceProfileID: "lodestar-mmtel",
			IMPUs: []model.IMPU{
				{URI: "sip:conference@" + domain, PSI: true, ASName: confAS, ImplicitSet: 1},
				{URI: "sip:room-template@" + domain, Wildcard: "sip:room-!.*!@" + domain, PSI: true, ImplicitSet: 2},
			}}}
	model.ApplyDefaults(svc, mem)
	if err := s.Core.Policy.ValidateSubscriber(ctx, svc, mem); err != nil {
		t.Fatalf("PSI subscriber rejected: %v", err)
	}
	if err := s.Core.Store.Put(ctx, svc); err != nil {
		t.Fatal(err)
	}
	icscf := newElement(t, s, "icscf."+domain, domain, map[d.AppSpec][]uint32{{ID: d.AppCx, Vendor: d.Vendor3GPP}: {d.CmdRegistrationTermination}})
	as := newElement(t, s, "conf."+domain, domain, map[d.AppSpec][]uint32{{ID: d.AppSh, Vendor: d.Vendor3GPP}: {d.CmdPushNotification}})
	lir := func(uri string) *d.Message {
		return icscf.send(t, d.AppCx, d.CmdLocationInfo, domain, d.PublicIdentity.Str(uri))
	}
	expCode := func(m *d.Message) uint32 { c, _, _ := m.ResultCodes(); return c }

	// A PSI hosted by an AS routes straight to it.
	if a := lir("sip:conference@" + domain); expCode(a) != d.ResultSuccess || a.Str(d.ServerName) != confAS {
		t.Fatalf("PSI LIA = %d %q", expCode(a), a.Str(d.ServerName))
	}
	// Wildcarded PSI: any room matches and the pattern is returned.
	a := lir("sip:room-4711@" + domain)
	if expCode(a) != d.ExpUnregisteredService || a.Str(d.WildcardedPSI) != "sip:room-!.*!@"+domain || a.Find(d.ServerCapabilities) == nil {
		t.Fatalf("wildcard LIA = %d %q", expCode(a), a.Str(d.WildcardedPSI))
	}
	if expCode(lir("sip:lobby-1@"+domain)) != d.ExpErrorUserUnknown {
		t.Fatal("non-matching identity resolved")
	}

	// PSI activation over Sh.
	ui := d.UserIdentity.Group(d.PublicIdentity.Str("sip:conference@" + domain))
	shData := func(body string) *d.AVP { return d.ShUserData.Raw([]byte(body)) }
	if a := as.send(t, d.AppSh, d.CmdProfileUpdate, domain, ui, d.DataReference.U32(18),
		shData(`<Sh-Data><Sh-IMS-Data><PSIActivation>0</PSIActivation></Sh-IMS-Data></Sh-Data>`)); expCode(a) != d.ResultSuccess {
		t.Fatalf("PSI deactivation PUA = %d", expCode(a))
	}
	if expCode(lir("sip:conference@"+domain)) != d.ExpErrorUserUnknown {
		t.Fatal("inactive PSI still routable")
	}
	uda := as.send(t, d.AppSh, d.CmdUserData, domain, ui, d.DataReference.U32(18))
	if !strings.Contains(string(uda.Find(d.ShUserData).Bytes()), "<PSIActivation>0</PSIActivation>") {
		t.Fatalf("PSI activation UDA = %s", uda.Find(d.ShUserData).Bytes())
	}
	as.send(t, d.AppSh, d.CmdProfileUpdate, domain, ui, d.DataReference.U32(18),
		shData(`<Sh-Data><Sh-IMS-Data><PSIActivation>1</PSIActivation></Sh-IMS-Data></Sh-Data>`))
	if expCode(lir("sip:conference@"+domain)) != d.ResultSuccess {
		t.Fatal("reactivated PSI not routable")
	}
	// PSI activation applies only to PSIs.
	user := d.UserIdentity.Group(d.PublicIdentity.Str("sip:+447700900001@" + domain))
	if expCode(as.send(t, d.AppSh, d.CmdUserData, domain, user, d.DataReference.U32(18))) != d.ExpErrorOperationNotAllowed {
		t.Fatal("PSI activation read for a user identity")
	}

	// DSAI: dynamic service activation per tag.
	if a := as.send(t, d.AppSh, d.CmdProfileUpdate, domain, user, d.DataReference.U32(19),
		shData(`<Sh-Data><Sh-IMS-Data><DSAI><DSAI-Tag>callforward</DSAI-Tag><DSAI-Value>1</DSAI-Value></DSAI></Sh-IMS-Data></Sh-Data>`)); expCode(a) != d.ResultSuccess {
		t.Fatalf("DSAI PUA = %d", expCode(a))
	}
	body := string(as.send(t, d.AppSh, d.CmdUserData, domain, user, d.DataReference.U32(19), d.DSAITag.Raw([]byte("callforward")),
		d.DSAITag.Raw([]byte("voicemail"))).Find(d.ShUserData).Bytes())
	if !strings.Contains(body, "<DSAI><DSAI-Tag>callforward</DSAI-Tag><DSAI-Value>1</DSAI-Value></DSAI>") ||
		!strings.Contains(body, "<DSAI><DSAI-Tag>voicemail</DSAI-Tag><DSAI-Value>0</DSAI-Value></DSAI>") {
		t.Fatalf("DSAI UDA = %s", body)
	}
}
