package hss

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/auth"
	"lodestarnetworks.co.uk/hyperion/internal/config"
	"lodestarnetworks.co.uk/hyperion/internal/model"
)

// sbiPeer is an h2c test server standing in for an NRF or AMF; it records
// every request it receives.
type sbiPeer struct {
	srv *httptest.Server
	mu  sync.Mutex
	got []sbiCall
	ch  chan sbiCall
}

type sbiCall struct {
	Method, Path string
	Proto        int
	Body         map[string]any
	Raw          []byte
}

func newSBIPeer(t *testing.T, status int) *sbiPeer {
	t.Helper()
	p := &sbiPeer{ch: make(chan sbiCall, 32)}
	p.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		c := sbiCall{Method: r.Method, Path: r.URL.Path, Proto: r.ProtoMajor, Raw: raw}
		_ = json.Unmarshal(raw, &c.Body)
		p.mu.Lock()
		p.got = append(p.got, c)
		p.mu.Unlock()
		p.ch <- c
		if r.Method == http.MethodPut {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"heartBeatTimer":1}`))
			return
		}
		w.WriteHeader(status)
	}))
	var prot http.Protocols
	prot.SetHTTP1(true)
	prot.SetUnencryptedHTTP2(true)
	p.srv.Config.Protocols = &prot
	p.srv.Start()
	t.Cleanup(p.srv.Close)
	return p
}

func (p *sbiPeer) wait(t *testing.T, method, pathPrefix string) sbiCall {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case c := <-p.ch:
			if c.Method == method && strings.HasPrefix(c.Path, pathPrefix) {
				return c
			}
		case <-deadline:
			t.Fatalf("no %s %s received", method, pathPrefix)
		}
	}
}

func h2c() *http.Client {
	var p http.Protocols
	p.SetUnencryptedHTTP2(true)
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Protocols: &p}}
}

func sbi(t *testing.T, cl *http.Client, method, url string, body any, want int) (map[string]any, http.Header) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, url, rd)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "AUSF-test")
	resp, err := cl.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.ProtoMajor != 2 {
		t.Fatalf("SBI answered over HTTP/%d", resp.ProtoMajor)
	}
	if resp.StatusCode != want {
		t.Fatalf("%s %s = %d, want %d: %s", method, url, resp.StatusCode, want, raw)
	}
	var out map[string]any
	if len(raw) > 0 && raw[0] == '{' {
		_ = json.Unmarshal(raw, &out)
	}
	return out, resp.Header
}

func unhex(t *testing.T, v any) []byte {
	t.Helper()
	s, _ := v.(string)
	b, err := hex.DecodeString(s)
	if err != nil || len(b) == 0 {
		t.Fatalf("bad hex %v", v)
	}
	return b
}

func TestUDM5GAuthenticationAndRegistration(t *testing.T) {
	nrf := newSBIPeer(t, http.StatusNoContent)
	amf := newSBIPeer(t, http.StatusNoContent)
	hnPriv := make([]byte, 32)
	_, _ = rand.Read(hnPriv)
	hk, err := auth.NewHomeNetworkKey(1, auth.SchemeProfileA, hnPriv)
	if err != nil {
		t.Fatal(err)
	}
	s := startHSSWith(t, func(c *config.Config) {
		c.FiveG.UDM = config.UDM{Enabled: true, Listen: "127.0.0.1:0", NRF: nrf.srv.URL, APIRoot: "http://127.0.0.1:7777",
			Heartbeat: config.Duration{Duration: time.Second}}
		c.FiveG.HNKeys = []config.HNKey{{ID: 1, Scheme: auth.SchemeProfileA, PrivateKey: hex.EncodeToString(hnPriv)}}
	})
	ctx := context.Background()
	base := "http://" + s.UDMAddr.String()
	cl := h2c()
	const imsi, snn = "999700000000001", "5G:mnc070.mcc999.3gppnetwork.org"

	// NRF registration and heartbeat.
	reg := nrf.wait(t, http.MethodPut, "/nnrf-nfm/v1/nf-instances/")
	if reg.Proto != 2 || reg.Body["nfType"] != "UDM" || len(reg.Body["nfServices"].([]any)) != 3 {
		t.Fatalf("NF profile = %s", reg.Raw)
	}
	if !strings.Contains(string(reg.Raw), `"mcc":"999","mnc":"70"`) {
		t.Fatalf("PLMN list missing: %s", reg.Raw)
	}
	if hb := nrf.wait(t, http.MethodPatch, "/nnrf-nfm/v1/nf-instances/"); !strings.Contains(string(hb.Raw), "REGISTERED") {
		t.Fatalf("heartbeat = %s", hb.Raw)
	}

	// 5G-AKA with a SUCI concealed under profile A.
	out, err := auth.ConcealForTest(auth.SchemeProfileA, hk.PublicKey(), imsi[5:])
	if err != nil {
		t.Fatal(err)
	}
	suci := "suci-0-999-70-0000-1-1-" + hex.EncodeToString(out)
	res, _ := sbi(t, cl, http.MethodPost, base+"/nudm-ueau/v1/"+suci+"/security-information/generate-auth-data",
		map[string]any{"servingNetworkName": snn, "ausfInstanceId": "ausf-1"}, http.StatusOK)
	if res["authType"] != "5G_AKA" || res["supi"] != "imsi-"+imsi {
		t.Fatalf("auth result = %v", res)
	}
	av := res["authenticationVector"].(map[string]any)
	randV, autn := unhex(t, av["rand"]), unhex(t, av["autn"])
	m, _ := auth.NewMilenage(testK, testOPc, true)
	xres, ck, ik, _ := m.F2345(randV)
	sqn := usimCheck(t, randV, autn, xres, true)
	if !bytes.Equal(unhex(t, av["xresStar"]), auth.XRESStar(ck, ik, snn, randV, xres)) {
		t.Fatal("XRES* does not match the UE's RES*")
	}
	if !bytes.Equal(unhex(t, av["kausf"]), auth.KAUSF(ck, ik, snn, autn[:6])) {
		t.Fatal("KAUSF does not match the UE's")
	}

	// Re-synchronisation through resynchronizationInfo.
	sqnMS := (sqn>>5 + 500) << 5
	randR := make([]byte, 16)
	_, _ = rand.Read(randR)
	sb := make([]byte, 8)
	binary.BigEndian.PutUint64(sb, sqnMS)
	ak := m.F5Star(randR)
	auts := make([]byte, 0, 14)
	for i, b := range sb[2:] {
		auts = append(auts, b^ak[i])
	}
	auts = append(auts, m.F1Star(randR, sb[2:], []byte{0, 0})...)
	res, _ = sbi(t, cl, http.MethodPost, base+"/nudm-ueau/v1/imsi-"+imsi+"/security-information/generate-auth-data",
		map[string]any{"servingNetworkName": snn, "ausfInstanceId": "ausf-1",
			"resynchronizationInfo": map[string]string{"rand": hex.EncodeToString(randR), "auts": hex.EncodeToString(auts)}}, http.StatusOK)
	av = res["authenticationVector"].(map[string]any)
	r2, a2 := unhex(t, av["rand"]), unhex(t, av["autn"])
	x2, _, _, _ := m.F2345(r2)
	if got := usimCheck(t, r2, a2, x2, true); got>>5 <= sqnMS>>5 {
		t.Fatalf("SQN %d not beyond the USIM's %d", got>>5, sqnMS>>5)
	}

	// EAP-AKA' for a subscriber provisioned for it.
	sub3, _ := s.Core.Store.Subscriber(ctx, "999700000000003")
	sub3.FiveG = model.FiveGProfile{Enabled: true, AuthMethod: "EAP_AKA_PRIME"}
	if err := s.Core.Store.Put(ctx, sub3); err != nil {
		t.Fatal(err)
	}
	res, _ = sbi(t, cl, http.MethodPost, base+"/nudm-ueau/v1/imsi-999700000000003/security-information/generate-auth-data",
		map[string]any{"servingNetworkName": snn}, http.StatusOK)
	av = res["authenticationVector"].(map[string]any)
	r3, a3 := unhex(t, av["rand"]), unhex(t, av["autn"])
	x3, ck3, ik3, _ := m.F2345(r3)
	ckp, ikp := auth.CKIKPrime(ck3, ik3, snn, a3[:6])
	if res["authType"] != "EAP_AKA_PRIME" || av["avType"] != "EAP_AKA_PRIME" || !bytes.Equal(unhex(t, av["xres"]), x3) ||
		!bytes.Equal(unhex(t, av["ckPrime"]), ckp) || !bytes.Equal(unhex(t, av["ikPrime"]), ikp) {
		t.Fatalf("EAP-AKA' vector = %v", av)
	}

	// Refusals: foreign serving network, unknown SUPI, member without 5G.
	res, _ = sbi(t, cl, http.MethodPost, base+"/nudm-ueau/v1/imsi-"+imsi+"/security-information/generate-auth-data",
		map[string]any{"servingNetworkName": "5G:mnc001.mcc001.3gppnetwork.org"}, http.StatusForbidden)
	if res["cause"] != "SERVING_NETWORK_NOT_AUTHORIZED" {
		t.Fatalf("foreign network = %v", res)
	}
	if res, _ = sbi(t, cl, http.MethodGet, base+"/nudm-sdm/v2/imsi-999709999999999/am-data", nil, http.StatusNotFound); res["cause"] != "USER_NOT_FOUND" {
		t.Fatalf("unknown SUPI = %v", res)
	}
	sbi(t, cl, http.MethodGet, base+"/nudm-sdm/v2/imsi-999710000000001/am-data", nil, http.StatusForbidden)
	if res, _ = sbi(t, cl, http.MethodPost, base+"/nudm-ueau/v1/suci-0-999-70-0000-1-9-00/security-information/generate-auth-data",
		map[string]any{"servingNetworkName": snn}, http.StatusNotImplemented); res["cause"] != "UNSUPPORTED_PROTECTION_SCHEME" {
		t.Fatalf("unknown HN key = %v", res)
	}

	// Authentication result confirmation.
	if _, hdr := sbi(t, cl, http.MethodPost, base+"/nudm-ueau/v1/imsi-"+imsi+"/auth-events",
		map[string]any{"nfInstanceId": "ausf-1", "success": true, "timeStamp": time.Now().UTC().Format(time.RFC3339), "authType": "5G_AKA",
			"servingNetworkName": snn}, http.StatusCreated); !strings.Contains(hdr.Get("Location"), "/auth-events/") {
		t.Fatalf("auth event Location = %q", hdr.Get("Location"))
	}
	waitState(t, s, imsi, func(st *model.EPSState) bool { return st.LastAuth5G != nil })

	// Subscription data.
	am, _ := sbi(t, cl, http.MethodGet, base+"/nudm-sdm/v2/imsi-"+imsi+"/am-data?plmn-id=%7B%22mcc%22%3A%22999%22%2C%22mnc%22%3A%2270%22%7D", nil, http.StatusOK)
	if g := am["gpsis"].([]any); g[0] != "msisdn-447700900001" {
		t.Fatalf("gpsis = %v", g)
	}
	if ambr := am["subscribedUeAmbr"].(map[string]any); ambr["uplink"] != "100 Mbps" || ambr["downlink"] != "300 Mbps" {
		t.Fatalf("UE-AMBR = %v", ambr)
	}
	sel, _ := sbi(t, cl, http.MethodGet, base+"/nudm-sdm/v2/imsi-"+imsi+"/smf-select-data", nil, http.StatusOK)
	dnns := sel["subscribedSnssaiInfos"].(map[string]any)["01"].(map[string]any)["dnnInfos"].([]any)
	if len(dnns) != 2 || dnns[0].(map[string]any)["dnn"] != "internet" || dnns[0].(map[string]any)["defaultDnnIndicator"] != true {
		t.Fatalf("SMF selection data = %v", dnns)
	}
	req, _ := http.NewRequest(http.MethodGet, base+"/nudm-sdm/v2/imsi-"+imsi+"/sm-data?single-nssai=%7B%22sst%22%3A1%7D&dnn=internet", nil)
	resp, err := cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var sm []map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&sm)
	resp.Body.Close()
	if len(sm) != 1 {
		t.Fatalf("sm-data = %v", sm)
	}
	dnnCfg := sm[0]["dnnConfigurations"].(map[string]any)["internet"].(map[string]any)
	if q := dnnCfg["5gQosProfile"].(map[string]any)["5qi"]; q != float64(9) || dnnCfg["pduSessionTypes"].(map[string]any)["defaultSessionType"] == "" {
		t.Fatalf("DNN configuration = %v", dnnCfg)
	}
	if sets, _ := sbi(t, cl, http.MethodGet, base+"/nudm-sdm/v2/imsi-"+imsi+"?dataset-names=AM,SMF_SEL", nil, http.StatusOK); sets["amData"] == nil || sets["smfSelData"] == nil {
		t.Fatalf("data sets = %v", sets)
	}

	// SDM subscription: a provisioning change is notified to the AMF.
	sbi(t, cl, http.MethodPost, base+"/nudm-sdm/v2/imsi-"+imsi+"/sdm-subscriptions",
		map[string]any{"nfInstanceId": "amf-1", "callbackReference": amf.srv.URL + "/sdm-notify/1", "monitoredResourceUris": []string{"/am-data"}}, http.StatusCreated)
	cookie := loginAs(t, s, "admin", adminPW)
	var subJSON map[string]any
	getJSON(t, cookie, s, "/api/v1/subscribers/"+imsi, &subJSON)
	subObj := subJSON
	if inner, ok := subJSON["subscriber"].(map[string]any); ok {
		subObj = inner
	}
	subObj["eps"].(map[string]any)["ambr_dl"] = 500_000_000
	putJSON(t, cookie, s, "/api/v1/subscribers/"+imsi, subObj)
	if n := amf.wait(t, http.MethodPost, "/sdm-notify/1"); !strings.Contains(string(n.Raw), "500 Mbps") {
		t.Fatalf("SDM notification = %s", n.Raw)
	}

	// UECM: AMF registration, then a second AMF takes over.
	amfReg := func(id string, initial bool) map[string]any {
		return map[string]any{"amfInstanceId": id, "deregCallbackUri": amf.srv.URL + "/dereg/" + id, "ratType": "NR",
			"initialRegistrationInd": initial, "pei": "imeisv-0010100400000201",
			"guami": map[string]any{"plmnId": map[string]string{"mcc": "999", "mnc": "70"}, "amfId": "cafe00"}}
	}
	sbi(t, cl, http.MethodPut, base+"/nudm-uecm/v1/imsi-"+imsi+"/registrations/amf-3gpp-access", amfReg("amf-1", true), http.StatusCreated)
	sbi(t, cl, http.MethodPut, base+"/nudm-uecm/v1/imsi-"+imsi+"/registrations/amf-3gpp-access", amfReg("amf-1", false), http.StatusOK)
	if got, _ := sbi(t, cl, http.MethodGet, base+"/nudm-uecm/v1/imsi-"+imsi+"/registrations/amf-3gpp-access", nil, http.StatusOK); got["amfInstanceId"] != "amf-1" {
		t.Fatalf("registration = %v", got)
	}
	sbi(t, cl, http.MethodPut, base+"/nudm-uecm/v1/imsi-"+imsi+"/registrations/amf-3gpp-access", amfReg("amf-2", true), http.StatusCreated)
	if d := amf.wait(t, http.MethodPost, "/dereg/amf-1"); d.Body["deregReason"] != "UE_INITIAL_REGISTRATION" || d.Proto != 2 {
		t.Fatalf("old AMF notification = %s (HTTP/%d)", d.Raw, d.Proto)
	}
	st := waitState(t, s, imsi, func(st *model.EPSState) bool { return st.AMFInstanceID == "amf-2" })
	if st.IMEI != "00101004000002" {
		t.Fatalf("PEI not recorded: %q", st.IMEI)
	}

	// SMF registration for a PDU session.
	sbi(t, cl, http.MethodPut, base+"/nudm-uecm/v1/imsi-"+imsi+"/registrations/smf-registrations/5",
		map[string]any{"smfInstanceId": "smf-1", "pduSessionId": 5, "dnn": "internet", "singleNssai": map[string]any{"sst": 1},
			"plmnId": map[string]string{"mcc": "999", "mnc": "70"}}, http.StatusCreated)
	if uec, _ := sbi(t, cl, http.MethodGet, base+"/nudm-sdm/v2/imsi-"+imsi+"/ue-context-in-smf-data", nil, http.StatusOK); uec["pduSessions"].(map[string]any)["5"] == nil {
		t.Fatalf("UE context in SMF = %v", uec)
	}
	sbi(t, cl, http.MethodDelete, base+"/nudm-uecm/v1/imsi-"+imsi+"/registrations/smf-registrations/5", nil, http.StatusNoContent)
	sbi(t, cl, http.MethodDelete, base+"/nudm-uecm/v1/imsi-"+imsi+"/registrations/smf-registrations/5", nil, http.StatusNotFound)

	// Suspending the subscriber deregisters it from the AMF.
	subObj["status"] = "suspended"
	putJSON(t, cookie, s, "/api/v1/subscribers/"+imsi, subObj)
	if d := amf.wait(t, http.MethodPost, "/dereg/amf-2"); d.Body["deregReason"] != "SUBSCRIPTION_WITHDRAWN" {
		t.Fatalf("withdrawal notification = %s", d.Raw)
	}

	// The SBI shows in the trace without the SUCI's scheme output.
	entries := s.Core.Trace.Query(imsi, "", "", 200)
	foundSUCI := false
	for _, e := range entries {
		if e.App != "SBI" {
			continue
		}
		for _, n := range e.AVPs {
			if n.Name == "Path" && strings.Contains(n.Value, "suci-") {
				foundSUCI = true
				if strings.Contains(n.Value, hex.EncodeToString(out)) {
					t.Fatal("SUCI scheme output leaked into the trace")
				}
			}
		}
	}
	if !foundSUCI {
		t.Fatal("SUCI request missing from the trace")
	}

	// Graceful shutdown deregisters from the NRF.
	sctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	s.UDM.Close(sctx)
	nrf.wait(t, http.MethodDelete, "/nnrf-nfm/v1/nf-instances/"+s.UDM.InstanceID())
}

func putJSON(t *testing.T, cl *http.Client, s *Server, path string, v any) {
	t.Helper()
	b, _ := json.Marshal(v)
	req, _ := http.NewRequest(http.MethodPut, "http://"+s.HTTPAddr.String()+path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-HSS-CSRF", "1")
	resp, err := cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("PUT %s = %d: %s", path, resp.StatusCode, raw)
	}
}
