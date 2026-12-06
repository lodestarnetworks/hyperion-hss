// Package udm implements the 5G Unified Data Management service-based
// interface: UE authentication (Nudm_UEAuthentication, TS 29.503 §5.4),
// subscriber data management (Nudm_SDM §5.2) and UE context management
// (Nudm_UECM §5.3), registered with an NRF (TS 29.510). Subscribers, keys and
// SQNs are shared with the EPC applications, so a SIM authenticates the same
// way on 2G, 3G, 4G and 5G.
package udm

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/config"
	"lodestarnetworks.co.uk/hyperion/internal/core"
	"lodestarnetworks.co.uk/hyperion/internal/diameter"
	"lodestarnetworks.co.uk/hyperion/internal/federation"
	"lodestarnetworks.co.uk/hyperion/internal/model"
	"lodestarnetworks.co.uk/hyperion/internal/store"
	"lodestarnetworks.co.uk/hyperion/internal/trace"
)

// Server is the UDM SBI endpoint.
type Server struct {
	c          *core.Core
	cfg        config.UDM
	log        *slog.Logger
	allow      []*net.IPNet
	srv        *http.Server
	client     *http.Client
	instanceID string

	mu   sync.Mutex
	subs map[string]*sdmSub

	stop      chan struct{}
	done      chan struct{}
	closeOnce sync.Once

	ausf ausfStore
}

type sdmSub struct {
	ID           string   `json:"subscriptionId"`
	IMSI         string   `json:"-"`
	NFInstanceID string   `json:"nfInstanceId"`
	Callback     string   `json:"callbackReference"`
	Resources    []string `json:"monitoredResourceUris"`
}

// New creates the UDM and registers it with the core for UDM-initiated procedures.
func New(c *core.Core, cfg config.UDM) *Server {
	if cfg.Heartbeat.Duration <= 0 {
		cfg.Heartbeat.Duration = 30 * time.Second
	}
	s := &Server{c: c, cfg: cfg, log: c.Log.With("component", "udm"), subs: map[string]*sdmSub{}}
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
	var cp http.Protocols
	cp.SetHTTP2(true)
	cp.SetUnencryptedHTTP2(true) // SBI peers speak HTTP/2; plain http:// URIs use h2c prior knowledge
	s.client = &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Protocols: &cp, MaxIdleConnsPerHost: 4,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}}
	c.UDM = s
	return s
}

// SetClient replaces the HTTP client used for NRF and AMF callbacks (tests).
func (s *Server) SetClient(cl *http.Client) { s.client = cl }

// InstanceID returns the NF instance id advertised to the NRF.
func (s *Server) InstanceID() string { return s.instanceID }

type dscpListener struct {
	net.Listener
	dscp int
}

func (l dscpListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil && l.dscp > 0 {
		_ = diameter.SetDSCP(c, l.dscp)
	}
	return c, err
}

// Listen serves the SBI over h2c (or HTTP/2 over TLS when configured) and
// starts NRF registration.
func (s *Server) Listen(ctx context.Context, addr string) (net.Addr, error) {
	if err := s.loadInstanceID(ctx); err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	var p http.Protocols
	p.SetHTTP1(true)
	p.SetUnencryptedHTTP2(true)
	s.srv = &http.Server{Handler: s.Handler(), Protocols: &p, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second}
	l := net.Listener(dscpListener{ln, s.cfg.DSCP})
	go func() {
		var err error
		if t := s.cfg.TLS; t != nil {
			p.SetHTTP2(true)
			err = s.srv.ServeTLS(l, t.Cert, t.Key)
		} else {
			err = s.srv.Serve(l)
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.log.Error("UDM SBI server stopped", "err", err)
		}
	}()
	if s.cfg.NRF != "" {
		s.stop, s.done = make(chan struct{}), make(chan struct{})
		go s.nrfLoop()
	}
	s.log.Info("UDM SBI listening", "address", ln.Addr().String(), "nf_instance_id", s.instanceID, "nrf", s.cfg.NRF)
	return ln.Addr(), nil
}

// Close deregisters from the NRF and stops the server.
func (s *Server) Close(ctx context.Context) {
	s.closeOnce.Do(func() {
		if s.stop != nil {
			close(s.stop)
			select {
			case <-s.done:
			case <-ctx.Done():
			}
		}
		if s.srv != nil {
			_ = s.srv.Shutdown(ctx)
		}
	})
}

func (s *Server) loadInstanceID(ctx context.Context) error {
	if s.cfg.NFInstanceID != "" {
		s.instanceID = s.cfg.NFInstanceID
		return nil
	}
	if v, err := s.c.Store.GetMeta(ctx, "udm.nf_instance_id"); err == nil && v != "" {
		s.instanceID = v
		return nil
	}
	s.instanceID = newUUID()
	return s.c.Store.SetMeta(ctx, "udm.nf_instance_id", s.instanceID)
}

func newUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// --- HTTP plumbing ---------------------------------------------------------------------

type ctxKey struct{}

type traceInfo struct{ supi string }

func noteSUPI(r *http.Request, imsi string) {
	if ti, ok := r.Context().Value(ctxKey{}).(*traceInfo); ok {
		ti.supi = imsi
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) { r.status = code; r.ResponseWriter.WriteHeader(code) }

// Handler returns the SBI routes behind the source allow-list and tracing.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /nudm-ueau/v1/{ue}/security-information/generate-auth-data", s.generateAuthData)
	mux.HandleFunc("POST /nudm-ueau/v1/{ue}/auth-events", s.authEvent)
	mux.HandleFunc("PUT /nudm-ueau/v1/{ue}/auth-events/{id}", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })

	mux.HandleFunc("GET /nudm-sdm/v2/{ue}", s.sdmDataSets)
	mux.HandleFunc("GET /nudm-sdm/v2/{ue}/am-data", s.sdmGet(func(sub *model.Subscriber, r *http.Request) any { return s.amData(sub) }))
	mux.HandleFunc("GET /nudm-sdm/v2/{ue}/nssai", s.sdmGet(func(sub *model.Subscriber, r *http.Request) any { return nssai(sub) }))
	mux.HandleFunc("GET /nudm-sdm/v2/{ue}/smf-select-data", s.sdmGet(func(sub *model.Subscriber, r *http.Request) any { return s.smfSelData(r.Context(), sub) }))
	mux.HandleFunc("GET /nudm-sdm/v2/{ue}/sm-data", s.sdmGet(func(sub *model.Subscriber, r *http.Request) any {
		return s.smData(r.Context(), sub, r.URL.Query().Get("single-nssai"), r.URL.Query().Get("dnn"))
	}))
	mux.HandleFunc("GET /nudm-sdm/v2/{ue}/ue-context-in-smf-data", s.sdmGet(func(sub *model.Subscriber, r *http.Request) any { return s.uecSmfData(r.Context(), sub) }))
	mux.HandleFunc("GET /nudm-sdm/v2/{ue}/sms-data", s.sdmGet(func(sub *model.Subscriber, r *http.Request) any {
		return map[string]any{"smsSubscribed": sub.SMS.Enabled}
	}))
	mux.HandleFunc("GET /nudm-sdm/v2/{ue}/sms-mng-data", s.sdmGet(func(sub *model.Subscriber, r *http.Request) any { return smsMngData(sub) }))
	mux.HandleFunc("POST /nudm-sdm/v2/{ue}/sdm-subscriptions", s.sdmSubscribe)
	mux.HandleFunc("DELETE /nudm-sdm/v2/{ue}/sdm-subscriptions/{id}", s.sdmUnsubscribe)
	for _, ack := range []string{"sor-ack", "upu-ack", "subscribed-snssais-ack", "cag-ack"} {
		mux.HandleFunc("PUT /nudm-sdm/v2/{ue}/am-data/"+ack, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	}

	mux.HandleFunc("PUT /nudm-uecm/v1/{ue}/registrations/amf-3gpp-access", s.amfRegister)
	mux.HandleFunc("PATCH /nudm-uecm/v1/{ue}/registrations/amf-3gpp-access", s.amfUpdate)
	mux.HandleFunc("GET /nudm-uecm/v1/{ue}/registrations/amf-3gpp-access", s.amfGet)
	mux.HandleFunc("PUT /nudm-uecm/v1/{ue}/registrations/smf-registrations/{pdu}", s.smfRegister)
	mux.HandleFunc("DELETE /nudm-uecm/v1/{ue}/registrations/smf-registrations/{pdu}", s.smfDeregister)
	mux.HandleFunc("GET /nudm-uecm/v1/{ue}/registrations/smf-registrations", s.smfList)
	mux.HandleFunc("GET /nudm-uecm/v1/{ue}/registrations", s.registrations)

	if s.cfg.AUSF {
		mux.HandleFunc("POST /nausf-auth/v1/ue-authentications", s.ueAuthenticate)
		mux.HandleFunc("PUT /nausf-auth/v1/ue-authentications/{id}/5g-aka-confirmation", s.akaConfirm)
		mux.HandleFunc("DELETE /nausf-auth/v1/ue-authentications/{id}/5g-aka-confirmation", func(w http.ResponseWriter, r *http.Request) {
			s.ausf.take(r.PathValue("id"))
			w.WriteHeader(http.StatusNoContent)
		})
	}
	if s.cfg.EIR {
		mux.HandleFunc("GET /n5g-eir-eic/v1/equipment-status", s.equipmentStatus)
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.allowed(r.RemoteAddr) {
			problem(w, http.StatusForbidden, "NF_CONSUMER_REDIRECT_ONE_TXN", "source address not allowed")
			return
		}
		ti := &traceInfo{}
		r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, ti))
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		mux.ServeHTTP(rec, r)
		s.c.Metrics.Series.Add("sbi", 1)
		if s.c.Trace != nil {
			peer := r.Header.Get("User-Agent")
			if peer == "" || strings.HasPrefix(peer, "Go-http-client") {
				peer = r.RemoteAddr
			}
			cmd := command(r)
			path := r.URL.Path
			if i := strings.Index(path, "/suci-"); i >= 0 {
				path = path[:i] + "/suci-«concealed»"
			}
			nodes := []*trace.Node{{Name: "Method", Value: r.Method}, {Name: "Path", Value: path}}
			s.c.Trace.RecordEntry(true, &trace.Entry{Peer: peer, App: "SBI", Command: cmd, Request: true, User: ti.supi, AVPs: nodes})
			s.c.Trace.RecordEntry(false, &trace.Entry{Peer: peer, App: "SBI", Command: cmd, User: ti.supi, Result: uint32(rec.status),
				AVPs: []*trace.Node{{Name: "Status", Value: strconv.Itoa(rec.status) + " " + http.StatusText(rec.status)}}})
		}
	})
}

// command names an SBI operation for the trace, e.g. "ueau generate-auth-data".
func command(r *http.Request) string {
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) < 3 {
		return r.Method + " " + r.URL.Path
	}
	svc := strings.TrimPrefix(parts[0], "nudm-")
	rest := parts[3:]
	if n := len(rest); n > 2 {
		rest = rest[n-2:]
	}
	if len(rest) == 0 {
		return svc + " " + strings.ToLower(r.Method)
	}
	return svc + " " + strings.Join(rest, " ") + " " + strings.ToLower(r.Method)
}

func (s *Server) allowed(remote string) bool {
	if len(s.allow) == 0 {
		return true
	}
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && slices.ContainsFunc(s.allow, func(n *net.IPNet) bool { return n.Contains(ip) })
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// problem writes TS 29.500 ProblemDetails.
func problem(w http.ResponseWriter, status int, cause, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"title": http.StatusText(status), "status": status, "detail": detail, "cause": cause})
}

func readBody(r *http.Request, v any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	return dec.Decode(v)
}

// allowed5G reports whether a subscriber may use the 5GS.
func allowed5G(sub *model.Subscriber, mem *model.Member) bool {
	return mem.Services.FiveG && (sub.FiveG.Enabled || sub.EPS.Interworking5GS)
}

// subscriber resolves the {ue} path element (SUPI, SUCI or GPSI) and checks
// that the subscriber may use 5G.
func (s *Server) subscriber(w http.ResponseWriter, r *http.Request) (*model.Subscriber, *model.Member, bool) {
	ue := r.PathValue("ue")
	var imsi string
	var err error
	if strings.HasPrefix(ue, "msisdn-") {
		sub, e := s.c.Store.SubscriberByMSISDN(r.Context(), strings.TrimPrefix(ue, "msisdn-"))
		if e != nil {
			problem(w, http.StatusNotFound, "USER_NOT_FOUND", "unknown GPSI")
			return nil, nil, false
		}
		imsi = sub.IMSI
	} else if imsi, err = s.c.ResolveSUPI(ue); err != nil {
		if errors.Is(err, core.ErrSUCIScheme) {
			problem(w, http.StatusNotImplemented, "UNSUPPORTED_PROTECTION_SCHEME", err.Error())
		} else {
			problem(w, http.StatusBadRequest, "MANDATORY_IE_INCORRECT", err.Error())
		}
		return nil, nil, false
	}
	noteSUPI(r, imsi)
	load := s.c.Load
	if strings.HasSuffix(r.URL.Path, "/generate-auth-data") {
		load = func(ctx context.Context, imsi string) (*model.Subscriber, *model.Member, error) {
			return s.c.LoadOrProvision(ctx, imsi, "Nudm")
		}
	}
	sub, mem, err := load(r.Context(), imsi)
	if err != nil {
		problem(w, http.StatusNotFound, "USER_NOT_FOUND", "unknown or suspended subscriber")
		return nil, nil, false
	}
	if !allowed5G(sub, mem) {
		problem(w, http.StatusForbidden, "AUTHENTICATION_REJECTED", "subscription does not include 5G")
		return nil, nil, false
	}
	return sub, mem, true
}

// --- Nudm_UEAuthentication ----------------------------------------------------------------

var reSNN = regexp.MustCompile(`^5G:mnc([0-9]{3})\.mcc([0-9]{3})\.3gppnetwork\.org$`)

// plmnOf derives the serving PLMN from a serving network name (TS 24.501
// §9.12.1). The SNN always pads the MNC to three digits, so a federation
// PLMN with a two-digit MNC is preferred when one matches.
func (s *Server) plmnOf(ctx context.Context, snn string) (string, bool) {
	m := reSNN.FindStringSubmatch(snn)
	if m == nil {
		return "", false
	}
	mcc, mnc := m[2], m[1]
	cands := []string{mcc + mnc}
	if mnc[0] == '0' {
		cands = append(cands, mcc+mnc[1:])
	}
	for _, p := range cands {
		if s.c.Policy.MemberByPLMN(ctx, p) != nil {
			return p, true
		}
	}
	return cands[len(cands)-1], true
}

func (s *Server) generateAuthData(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ServingNetworkName string `json:"servingNetworkName"`
		AusfInstanceID     string `json:"ausfInstanceId"`
		Resync             *struct {
			RAND string `json:"rand"`
			AUTS string `json:"auts"`
		} `json:"resynchronizationInfo"`
	}
	if err := readBody(r, &in); err != nil || in.ServingNetworkName == "" {
		problem(w, http.StatusBadRequest, "MANDATORY_IE_INCORRECT", "servingNetworkName is required")
		return
	}
	sub, mem, ok := s.subscriber(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	plmn, ok := s.plmnOf(ctx, in.ServingNetworkName)
	if !ok {
		problem(w, http.StatusBadRequest, "MANDATORY_IE_INCORRECT", "malformed servingNetworkName")
		return
	}
	if dec := s.c.Policy.CheckAccess(ctx, sub, mem, plmn, federation.ServiceData); !dec.Allowed {
		s.log.Info("5G authentication refused by federation policy", "imsi", sub.IMSI, "plmn", plmn, "reason", dec.Reason)
		problem(w, http.StatusForbidden, "SERVING_NETWORK_NOT_AUTHORIZED", dec.Reason)
		return
	}
	if in.Resync != nil {
		randV, e1 := hex.DecodeString(in.Resync.RAND)
		auts, e2 := hex.DecodeString(in.Resync.AUTS)
		if e1 != nil || e2 != nil || len(randV) != 16 || len(auts) != 14 {
			problem(w, http.StatusBadRequest, "MANDATORY_IE_INCORRECT", "malformed resynchronizationInfo")
			return
		}
		if err := s.c.Resync(ctx, sub, randV, auts); err != nil {
			problem(w, http.StatusForbidden, "AUTHENTICATION_REJECTED", "AUTS verification failed")
			return
		}
	}
	method := sub.FiveG.AuthMethod
	typ := core.Vec5G
	if method == "EAP_AKA_PRIME" {
		typ = core.VecEAPAKAPrime
	} else {
		method = "5G_AKA"
	}
	avs, err := s.c.GenerateVectors(ctx, sub, 1, typ, core.VectorOpts{NetworkName: in.ServingNetworkName, OriginHost: "ausf:" + in.AusfInstanceID})
	if err != nil {
		if errors.Is(err, core.ErrNoKeys) {
			problem(w, http.StatusForbidden, "AUTHENTICATION_REJECTED", "no authentication keys")
			return
		}
		s.log.Error("5G vector generation failed", "imsi", sub.IMSI, "err", err)
		problem(w, http.StatusInternalServerError, "SYSTEM_FAILURE", "vector generation failed")
		return
	}
	av := avs[0]
	vec := map[string]string{"rand": hex.EncodeToString(av.RAND), "autn": hex.EncodeToString(av.AUTN)}
	if typ == core.Vec5G {
		vec["avType"], vec["xresStar"], vec["kausf"] = "5G_HE_AKA", hex.EncodeToString(av.XRESStar), hex.EncodeToString(av.KAUSF)
	} else {
		vec["avType"], vec["xres"] = "EAP_AKA_PRIME", hex.EncodeToString(av.XRES)
		vec["ckPrime"], vec["ikPrime"] = hex.EncodeToString(av.CKPrime), hex.EncodeToString(av.IKPrime)
	}
	now := time.Now().UTC()
	s.c.UpdateEPSState(ctx, sub, func(st *model.EPSState) {
		st.LastAuthAt, st.LastAuthPLMN, st.LastAuthHost = &now, plmn, "ausf:"+in.AusfInstanceID
	})
	writeJSON(w, http.StatusOK, map[string]any{"authType": method, "authenticationVector": vec, "supi": "imsi-" + sub.IMSI})
}

func (s *Server) authEvent(w http.ResponseWriter, r *http.Request) {
	var in map[string]any
	if err := readBody(r, &in); err != nil {
		problem(w, http.StatusBadRequest, "MANDATORY_IE_INCORRECT", "malformed AuthEvent")
		return
	}
	sub, _, ok := s.subscriber(w, r)
	if !ok {
		return
	}
	if success, _ := in["success"].(bool); success {
		now := time.Now().UTC()
		s.c.UpdateEPSState(r.Context(), sub, func(st *model.EPSState) { st.LastAuth5G = &now })
	}
	id := newUUID()
	w.Header().Set("Location", s.apiRoot()+"/nudm-ueau/v1/imsi-"+sub.IMSI+"/auth-events/"+id)
	writeJSON(w, http.StatusCreated, in)
}

// --- Nudm_SDM ---------------------------------------------------------------------------

func bitrate(bps uint64) string {
	switch {
	case bps == 0:
		return "0 bps"
	case bps%1_000_000_000 == 0:
		return strconv.FormatUint(bps/1_000_000_000, 10) + " Gbps"
	case bps%1_000_000 == 0:
		return strconv.FormatUint(bps/1_000_000, 10) + " Mbps"
	case bps%1000 == 0:
		return strconv.FormatUint(bps/1000, 10) + " Kbps"
	}
	return strconv.FormatUint(bps, 10) + " bps"
}

func slices5G(sub *model.Subscriber) []model.SNSSAI {
	if len(sub.FiveG.NSSAI) > 0 {
		return sub.FiveG.NSSAI
	}
	return []model.SNSSAI{{SST: 1}}
}

func snssaiJSON(n model.SNSSAI) map[string]any {
	m := map[string]any{"sst": n.SST}
	if n.SD != "" {
		m["sd"] = strings.ToUpper(n.SD)
	}
	return m
}

func nssai(sub *model.Subscriber) map[string]any {
	all := slices5G(sub)
	var list []map[string]any
	for _, n := range all {
		list = append(list, snssaiJSON(n))
	}
	return map[string]any{"defaultSingleNssais": list[:1], "singleNssais": list}
}

func (s *Server) amData(sub *model.Subscriber) map[string]any {
	am := map[string]any{"nssai": nssai(sub)}
	if sub.MSISDN != "" {
		am["gpsis"] = []string{"msisdn-" + sub.MSISDN}
	}
	if sub.EPS.AMBRUL > 0 || sub.EPS.AMBRDL > 0 {
		am["subscribedUeAmbr"] = map[string]string{"uplink": bitrate(sub.EPS.AMBRUL), "downlink": bitrate(sub.EPS.AMBRDL)}
	}
	return am
}

func snssaiKey(n model.SNSSAI) string {
	k := fmt.Sprintf("%02X", n.SST)
	if n.SD != "" {
		k += strings.ToUpper(n.SD)
	}
	return k
}

func (s *Server) apns(ctx context.Context, sub *model.Subscriber) []*model.APNProfile {
	var out []*model.APNProfile
	for _, id := range sub.EPS.APNs {
		if p, err := store.Get[model.APNProfile](ctx, s.c.Store, id); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func (s *Server) smfSelData(ctx context.Context, sub *model.Subscriber) map[string]any {
	infos := map[string]any{}
	for _, n := range slices5G(sub) {
		var dnns []map[string]any
		for _, p := range s.apns(ctx, sub) {
			d := map[string]any{"dnn": p.APN}
			if p.ID == sub.EPS.DefaultAPN {
				d["defaultDnnIndicator"] = true
			}
			dnns = append(dnns, d)
		}
		infos[snssaiKey(n)] = map[string]any{"dnnInfos": dnns}
	}
	return map[string]any{"subscribedSnssaiInfos": infos}
}

func sessionTypes(pdn string) map[string]any {
	switch pdn {
	case "ipv6":
		return map[string]any{"defaultSessionType": "IPV6", "allowedSessionTypes": []string{"IPV6"}}
	case "ipv4v6":
		return map[string]any{"defaultSessionType": "IPV4V6", "allowedSessionTypes": []string{"IPV4V6", "IPV4", "IPV6"}}
	case "ipv4_or_ipv6":
		return map[string]any{"defaultSessionType": "IPV4", "allowedSessionTypes": []string{"IPV4", "IPV6"}}
	case "non_ip":
		return map[string]any{"defaultSessionType": "UNSTRUCTURED", "allowedSessionTypes": []string{"UNSTRUCTURED"}}
	case "ethernet":
		return map[string]any{"defaultSessionType": "ETHERNET", "allowedSessionTypes": []string{"ETHERNET"}}
	}
	return map[string]any{"defaultSessionType": "IPV4", "allowedSessionTypes": []string{"IPV4"}}
}

func dnnConfiguration(p *model.APNProfile) map[string]any {
	pc, pv := "NOT_PREEMPT", "NOT_PREEMPTABLE"
	if p.PreemptionCapability {
		pc = "MAY_PREEMPT"
	}
	if p.PreemptionVulnerability {
		pv = "PREEMPTABLE"
	}
	return map[string]any{
		"pduSessionTypes": sessionTypes(p.PDNType),
		"sscModes":        map[string]any{"defaultSscMode": "SSC_MODE_1", "allowedSscModes": []string{"SSC_MODE_1", "SSC_MODE_2", "SSC_MODE_3"}},
		"5gQosProfile": map[string]any{"5qi": p.QCI, "priorityLevel": p.ARPPriority,
			"arp": map[string]any{"priorityLevel": p.ARPPriority, "preemptCap": pc, "preemptVuln": pv}},
		"sessionAmbr": map[string]string{"uplink": bitrate(p.AMBRUL), "downlink": bitrate(p.AMBRDL)},
	}
}

func (s *Server) smData(ctx context.Context, sub *model.Subscriber, single, dnn string) []map[string]any {
	var want *model.SNSSAI
	if single != "" {
		var n model.SNSSAI
		if json.Unmarshal([]byte(single), &n) == nil {
			want = &n
		}
	}
	out := []map[string]any{}
	for _, n := range slices5G(sub) {
		if want != nil && (want.SST != n.SST || !strings.EqualFold(want.SD, n.SD)) {
			continue
		}
		cfgs := map[string]any{}
		for _, p := range s.apns(ctx, sub) {
			if dnn != "" && !strings.EqualFold(dnn, p.APN) {
				continue
			}
			cfgs[p.APN] = dnnConfiguration(p)
		}
		out = append(out, map[string]any{"singleNssai": snssaiJSON(n), "dnnConfigurations": cfgs})
	}
	return out
}

func (s *Server) uecSmfData(ctx context.Context, sub *model.Subscriber) map[string]any {
	st, _ := s.c.Store.EPSState(ctx, sub.IMSI)
	sessions := map[string]any{}
	if st != nil {
		for _, r := range st.SMFRegistrations {
			v := map[string]any{"pduSessionId": r.PDUSessionID, "smfInstanceId": r.SMFInstanceID, "dnn": r.DNN}
			if r.SNSSAI != nil {
				v["snssai"] = snssaiJSON(*r.SNSSAI)
			}
			sessions[strconv.Itoa(r.PDUSessionID)] = v
		}
	}
	return map[string]any{"pduSessions": sessions}
}

func smsMngData(sub *model.Subscriber) map[string]any {
	return map[string]any{"mtSmsSubscribed": sub.SMS.Enabled, "mtSmsBarringAll": sub.SMS.MTBarred,
		"moSmsSubscribed": sub.SMS.Enabled, "moSmsBarringAll": sub.SMS.MOBarred}
}

func (s *Server) sdmGet(fn func(*model.Subscriber, *http.Request) any) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sub, _, ok := s.subscriber(w, r)
		if !ok {
			return
		}
		writeJSON(w, http.StatusOK, fn(sub, r))
	}
}

func (s *Server) sdmDataSets(w http.ResponseWriter, r *http.Request) {
	sub, _, ok := s.subscriber(w, r)
	if !ok {
		return
	}
	names := strings.Split(r.URL.Query().Get("dataset-names"), ",")
	out := map[string]any{}
	for _, n := range names {
		switch strings.TrimSpace(n) {
		case "AM":
			out["amData"] = s.amData(sub)
		case "SMF_SEL":
			out["smfSelData"] = s.smfSelData(r.Context(), sub)
		case "UEC_SMF":
			out["uecSmfData"] = s.uecSmfData(r.Context(), sub)
		case "SMS_SUB":
			out["smsSubsData"] = map[string]any{"smsSubscribed": sub.SMS.Enabled}
		case "SMS_MNG":
			out["smsMngData"] = smsMngData(sub)
		case "SM":
			out["smData"] = s.smData(r.Context(), sub, "", "")
		}
	}
	if len(out) == 0 {
		problem(w, http.StatusBadRequest, "MANDATORY_IE_INCORRECT", "dataset-names is required")
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) sdmSubscribe(w http.ResponseWriter, r *http.Request) {
	var in sdmSub
	if err := readBody(r, &in); err != nil || in.Callback == "" {
		problem(w, http.StatusBadRequest, "MANDATORY_IE_INCORRECT", "callbackReference is required")
		return
	}
	sub, _, ok := s.subscriber(w, r)
	if !ok {
		return
	}
	in.ID, in.IMSI = newUUID(), sub.IMSI
	s.mu.Lock()
	n := 0
	for _, x := range s.subs {
		if x.IMSI == sub.IMSI {
			n++
		}
	}
	if n >= 8 { // bound per-UE state; AMFs re-subscribe on re-registration
		for id, x := range s.subs {
			if x.IMSI == sub.IMSI {
				delete(s.subs, id)
				break
			}
		}
	}
	s.subs[in.ID] = &in
	s.mu.Unlock()
	w.Header().Set("Location", s.apiRoot()+"/nudm-sdm/v2/imsi-"+sub.IMSI+"/sdm-subscriptions/"+in.ID)
	writeJSON(w, http.StatusCreated, in)
}

func (s *Server) sdmUnsubscribe(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	_, ok := s.subs[r.PathValue("id")]
	delete(s.subs, r.PathValue("id"))
	s.mu.Unlock()
	if !ok {
		problem(w, http.StatusNotFound, "SUBSCRIPTION_NOT_FOUND", "unknown SDM subscription")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// NotifyDataChange sends Nudm_SDM_Notification to every subscribed AMF/SMF.
func (s *Server) NotifyDataChange(ctx context.Context, imsi string) {
	sub, err := s.c.Store.Subscriber(ctx, imsi)
	if err != nil {
		return
	}
	s.mu.Lock()
	var targets []*sdmSub
	for _, x := range s.subs {
		if x.IMSI == imsi {
			targets = append(targets, x)
		}
	}
	s.mu.Unlock()
	res := s.apiRoot() + "/nudm-sdm/v2/imsi-" + imsi + "/am-data"
	body := map[string]any{"notifyItems": []map[string]any{{"resourceId": res,
		"changedItems": []map[string]any{{"op": "REPLACE", "path": "", "newValue": s.amData(sub)}}}}}
	for _, t := range targets {
		if err := s.post(ctx, t.Callback, body); err != nil {
			s.log.Warn("SDM change notification failed", "imsi", imsi, "callback", t.Callback, "err", err)
		}
	}
}

// --- Nudm_UECM --------------------------------------------------------------------------

type amfRegistration struct {
	AMFInstanceID          string          `json:"amfInstanceId"`
	DeregCallbackURI       string          `json:"deregCallbackUri"`
	GUAMI                  json.RawMessage `json:"guami,omitempty"`
	RATType                string          `json:"ratType,omitempty"`
	InitialRegistrationInd bool            `json:"initialRegistrationInd,omitempty"`
	DRFlag                 bool            `json:"drFlag,omitempty"`
	PEI                    string          `json:"pei,omitempty"`
	PurgeFlag              bool            `json:"purgeFlag,omitempty"`
}

// plmnID flattens a PlmnId object ({"mcc":"999","mnc":"70"}).
func plmnID(raw json.RawMessage) string {
	var p struct{ MCC, MNC string }
	if len(raw) == 0 || json.Unmarshal(raw, &p) != nil {
		return ""
	}
	return p.MCC + p.MNC
}

func guamiPLMN(raw json.RawMessage) string {
	var g struct {
		PLMNID json.RawMessage `json:"plmnId"`
	}
	if json.Unmarshal(raw, &g) != nil {
		return ""
	}
	return plmnID(g.PLMNID)
}

func (s *Server) amfRegister(w http.ResponseWriter, r *http.Request) {
	var in amfRegistration
	if err := readBody(r, &in); err != nil || in.AMFInstanceID == "" || in.DeregCallbackURI == "" || len(in.GUAMI) == 0 {
		problem(w, http.StatusBadRequest, "MANDATORY_IE_MISSING", "amfInstanceId, deregCallbackUri and guami are required")
		return
	}
	sub, mem, ok := s.subscriber(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	if plmn := guamiPLMN(in.GUAMI); plmn != "" {
		if dec := s.c.Policy.CheckAccess(ctx, sub, mem, plmn, federation.ServiceData); !dec.Allowed {
			problem(w, http.StatusForbidden, "ROAMING_NOT_ALLOWED", dec.Reason)
			return
		}
	}
	prev, _ := s.c.Store.EPSState(ctx, sub.IMSI)
	var oldAMF, oldURI string
	mmeRegistered := false
	if prev != nil {
		oldAMF, oldURI = prev.AMFInstanceID, prev.AMFDeregURI
		mmeRegistered = prev.MMEHost != "" && !prev.PurgedMME
	}
	now := time.Now().UTC()
	if v, ok := strings.CutPrefix(in.PEI, "imeisv-"); ok {
		s.c.SeenIMEI(ctx, sub.IMSI, v, "", "5g", "")
	} else if v, ok := strings.CutPrefix(in.PEI, "imei-"); ok {
		s.c.SeenIMEI(ctx, sub.IMSI, v, "", "5g", "")
	}
	s.c.UpdateEPSState(ctx, sub, func(st *model.EPSState) {
		st.AMFInstanceID, st.AMFDeregURI, st.AMFUpdatedAt, st.AMFGUAMI = in.AMFInstanceID, in.DeregCallbackURI, &now, string(in.GUAMI)
		if v, ok := strings.CutPrefix(in.PEI, "imeisv-"); ok {
			st.IMEI, st.SoftwareVersion = v[:min(14, len(v))], v[min(14, len(v)):]
		} else if v, ok := strings.CutPrefix(in.PEI, "imei-"); ok {
			st.IMEI = v
		}
	})
	if oldAMF != "" && oldAMF != in.AMFInstanceID && oldURI != "" {
		go s.notifyDereg(oldURI, sub.IMSI, "UE_INITIAL_REGISTRATION")
	}
	if oldAMF != in.AMFInstanceID {
		s.c.Emit(ctx, model.Event{Type: "5g.register", IMSI: sub.IMSI, MemberID: sub.MemberID, Interface: "Nudm", Node: in.AMFInstanceID,
			Data: map[string]any{"guami": string(in.GUAMI)}})
	}
	// Single-registration UEs moving from EPS to 5GS leave the MME (TS 23.502 §4.11).
	if mmeRegistered && !in.DRFlag && s.c.S6a != nil {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = s.c.S6a.CancelLocation(ctx, sub.IMSI, 0, false)
		}()
	}
	status := http.StatusCreated
	if oldAMF == in.AMFInstanceID {
		status = http.StatusOK
	} else {
		w.Header().Set("Location", s.apiRoot()+"/nudm-uecm/v1/imsi-"+sub.IMSI+"/registrations/amf-3gpp-access")
	}
	writeJSON(w, status, in)
}

func (s *Server) amfUpdate(w http.ResponseWriter, r *http.Request) {
	var in amfRegistration
	if err := readBody(r, &in); err != nil {
		problem(w, http.StatusBadRequest, "MANDATORY_IE_INCORRECT", "malformed modification")
		return
	}
	sub, _, ok := s.subscriber(w, r)
	if !ok {
		return
	}
	st, _ := s.c.Store.EPSState(r.Context(), sub.IMSI)
	if st == nil || st.AMFInstanceID == "" || in.AMFInstanceID != "" && in.AMFInstanceID != st.AMFInstanceID {
		problem(w, http.StatusForbidden, "INVALID_GUAMI", "the AMF is not registered for this UE")
		return
	}
	if in.PurgeFlag {
		s.c.UpdateEPSState(r.Context(), sub, func(st *model.EPSState) { st.AMFInstanceID, st.AMFDeregURI, st.AMFGUAMI = "", "", "" })
	} else if in.PEI != "" {
		s.c.UpdateEPSState(r.Context(), sub, func(st *model.EPSState) { st.IMEI = strings.TrimPrefix(strings.TrimPrefix(in.PEI, "imeisv-"), "imei-") })
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) amfReg(ctx context.Context, imsi string) map[string]any {
	st, _ := s.c.Store.EPSState(ctx, imsi)
	if st == nil || st.AMFInstanceID == "" {
		return nil
	}
	reg := map[string]any{"amfInstanceId": st.AMFInstanceID, "deregCallbackUri": st.AMFDeregURI}
	if st.AMFGUAMI != "" {
		reg["guami"] = json.RawMessage(st.AMFGUAMI)
	}
	return reg
}

func (s *Server) amfGet(w http.ResponseWriter, r *http.Request) {
	sub, _, ok := s.subscriber(w, r)
	if !ok {
		return
	}
	reg := s.amfReg(r.Context(), sub.IMSI)
	if reg == nil {
		problem(w, http.StatusNotFound, "CONTEXT_NOT_FOUND", "no AMF registration")
		return
	}
	writeJSON(w, http.StatusOK, reg)
}

func (s *Server) smfRegister(w http.ResponseWriter, r *http.Request) {
	var in struct {
		SMFInstanceID string          `json:"smfInstanceId"`
		PDUSessionID  int             `json:"pduSessionId"`
		SingleNSSAI   *model.SNSSAI   `json:"singleNssai"`
		DNN           string          `json:"dnn"`
		PLMNID        json.RawMessage `json:"plmnId"`
	}
	if err := readBody(r, &in); err != nil || in.SMFInstanceID == "" {
		problem(w, http.StatusBadRequest, "MANDATORY_IE_MISSING", "smfInstanceId is required")
		return
	}
	pdu, err := strconv.Atoi(r.PathValue("pdu"))
	if err != nil || pdu < 1 || pdu > 255 {
		problem(w, http.StatusBadRequest, "MANDATORY_IE_INCORRECT", "pduSessionId must be 1 to 255")
		return
	}
	sub, _, ok := s.subscriber(w, r)
	if !ok {
		return
	}
	now := time.Now().UTC()
	created := true
	s.c.UpdateEPSState(r.Context(), sub, func(st *model.EPSState) {
		st.SMFRegistrations = slices.DeleteFunc(st.SMFRegistrations, func(x model.SMFReg) bool {
			if x.PDUSessionID == pdu {
				created = false
				return true
			}
			return false
		})
		st.SMFRegistrations = append(st.SMFRegistrations, model.SMFReg{PDUSessionID: pdu, DNN: in.DNN, SNSSAI: in.SingleNSSAI,
			SMFInstanceID: in.SMFInstanceID, PLMN: plmnID(in.PLMNID), At: &now})
	})
	in.PDUSessionID = pdu
	if created {
		w.Header().Set("Location", s.apiRoot()+"/nudm-uecm/v1/imsi-"+sub.IMSI+"/registrations/smf-registrations/"+strconv.Itoa(pdu))
		writeJSON(w, http.StatusCreated, in)
		return
	}
	writeJSON(w, http.StatusOK, in)
}

func (s *Server) smfDeregister(w http.ResponseWriter, r *http.Request) {
	sub, _, ok := s.subscriber(w, r)
	if !ok {
		return
	}
	pdu, _ := strconv.Atoi(r.PathValue("pdu"))
	found := false
	s.c.UpdateEPSState(r.Context(), sub, func(st *model.EPSState) {
		st.SMFRegistrations = slices.DeleteFunc(st.SMFRegistrations, func(x model.SMFReg) bool {
			if x.PDUSessionID == pdu {
				found = true
				return true
			}
			return false
		})
	})
	if !found {
		problem(w, http.StatusNotFound, "CONTEXT_NOT_FOUND", "no SMF registration for that PDU session")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) smfRegs(ctx context.Context, imsi string) []map[string]any {
	st, _ := s.c.Store.EPSState(ctx, imsi)
	out := []map[string]any{}
	if st == nil {
		return out
	}
	for _, x := range st.SMFRegistrations {
		v := map[string]any{"smfInstanceId": x.SMFInstanceID, "pduSessionId": x.PDUSessionID, "dnn": x.DNN}
		if x.SNSSAI != nil {
			v["singleNssai"] = snssaiJSON(*x.SNSSAI)
		}
		out = append(out, v)
	}
	return out
}

func (s *Server) smfList(w http.ResponseWriter, r *http.Request) {
	sub, _, ok := s.subscriber(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"smfRegistrationList": s.smfRegs(r.Context(), sub.IMSI)})
}

func (s *Server) registrations(w http.ResponseWriter, r *http.Request) {
	sub, _, ok := s.subscriber(w, r)
	if !ok {
		return
	}
	out := map[string]any{}
	if reg := s.amfReg(r.Context(), sub.IMSI); reg != nil {
		out["amf3Gpp"] = reg
	}
	if regs := s.smfRegs(r.Context(), sub.IMSI); len(regs) > 0 {
		out["smfRegistration"] = map[string]any{"smfRegistrationList": regs}
	}
	writeJSON(w, http.StatusOK, out)
}

// notifyDereg sends Nudm_UECM_DeregistrationNotification to an AMF.
func (s *Server) notifyDereg(uri, imsi, reason string) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	if err := s.post(ctx, uri, map[string]any{"deregReason": reason}); err != nil {
		s.log.Warn("AMF deregistration notification failed", "imsi", imsi, "uri", uri, "err", err)
	}
}

// Deregister withdraws the UE from its AMF (subscription withdrawn or
// suspended) and forgets the 5G registrations.
func (s *Server) Deregister(ctx context.Context, imsi, reason string) error {
	sub, err := s.c.Store.Subscriber(ctx, imsi)
	if err != nil {
		return err
	}
	st, _ := s.c.Store.EPSState(ctx, imsi)
	if st == nil || st.AMFInstanceID == "" {
		return nil
	}
	err = s.post(ctx, st.AMFDeregURI, map[string]any{"deregReason": reason})
	s.c.UpdateEPSState(ctx, sub, func(st *model.EPSState) {
		st.AMFInstanceID, st.AMFDeregURI, st.AMFGUAMI, st.SMFRegistrations = "", "", "", nil
	})
	s.mu.Lock()
	for id, x := range s.subs {
		if x.IMSI == imsi {
			delete(s.subs, id)
		}
	}
	s.mu.Unlock()
	return err
}

func (s *Server) post(ctx context.Context, uri string, body any) error {
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, uri, strings.NewReader(string(b)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "UDM-"+s.instanceID)
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("callback answered %s", resp.Status)
	}
	return nil
}

func (s *Server) apiRoot() string {
	if s.cfg.APIRoot != "" {
		return strings.TrimRight(s.cfg.APIRoot, "/")
	}
	return "http://" + s.cfg.Listen
}
