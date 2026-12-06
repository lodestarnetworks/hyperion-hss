package udm

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

type nfService struct{ name, uri, full string }

var udmServices = []nfService{
	{"nudm-ueau", "v1", "1.3.0"},
	{"nudm-sdm", "v2", "2.3.0"},
	{"nudm-uecm", "v1", "1.3.0"},
}

// nfReg is one network function this process registers with the NRF.
type nfReg struct {
	id, nfType string
	services   []nfService
	infoKey    string // udmInfo, ausfInfo
}

// registrations lists the UDM and, when enabled, the co-hosted AUSF and
// 5G-EIR, each with its own stable instance id.
func (s *Server) nfRegs() []nfReg {
	out := []nfReg{{id: s.instanceID, nfType: "UDM", services: udmServices, infoKey: "udmInfo"}}
	if s.cfg.AUSF {
		out = append(out, nfReg{id: s.ausfID(), nfType: "AUSF", services: []nfService{{"nausf-auth", "v1", "1.3.0"}}, infoKey: "ausfInfo"})
	}
	if s.cfg.EIR {
		out = append(out, nfReg{id: s.eirID(), nfType: "5G_EIR", services: []nfService{{"n5g-eir-eic", "v1", "1.2.0"}}})
	}
	return out
}

// identityRanges advertises which SUPIs (per member PLMN) and GPSIs (per
// member number range) this HSS serves, so NRF discovery by SUPI or GPSI
// finds it (TS 29.510 §6.1.6.2.19).
func (s *Server) identityRanges(ctx context.Context) (supis, gpsis []map[string]string) {
	members := s.c.Policy.Members(ctx)
	sort.Slice(members, func(i, j int) bool { return members[i].ID < members[j].ID })
	for _, m := range members {
		for _, pl := range m.PLMNs {
			prefix := pl.MCC + pl.MNC
			pad := 15 - len(prefix)
			supis = append(supis, map[string]string{"start": prefix + strings.Repeat("0", pad), "end": prefix + strings.Repeat("9", pad)})
		}
		for _, r := range m.NumberRanges {
			if r.Start != "" && r.End != "" {
				gpsis = append(gpsis, map[string]string{"start": r.Start, "end": r.End})
			}
		}
	}
	return supis, gpsis
}

// nfProfile builds the NFProfile advertised to the NRF (TS 29.510 §6.1.6.2.2).
func (s *Server) nfProfile(ctx context.Context, reg nfReg) (map[string]any, error) {
	u, err := url.Parse(s.apiRoot())
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("udm.api_root %q is not a usable URI", s.cfg.APIRoot)
	}
	host, port := u.Hostname(), u.Port()
	if port == "" {
		port = map[string]string{"https": "443"}[u.Scheme]
		if port == "" {
			port = "80"
		}
	}
	p, _ := strconv.Atoi(port)
	ip := net.ParseIP(host)
	var plmns []map[string]string
	for _, m := range s.c.Policy.Members(ctx) {
		for _, pl := range m.PLMNs {
			plmns = append(plmns, map[string]string{"mcc": pl.MCC, "mnc": pl.MNC})
		}
	}
	var services []map[string]any
	for _, sv := range reg.services {
		svc := map[string]any{"serviceInstanceId": sv.name, "serviceName": sv.name, "scheme": u.Scheme, "nfServiceStatus": "REGISTERED",
			"versions": []map[string]string{{"apiVersionInUri": sv.uri, "apiFullVersion": sv.full}}}
		ep := map[string]any{"transport": "TCP", "port": p}
		switch {
		case ip == nil:
			svc["fqdn"] = host
		case ip.To4() != nil:
			ep["ipv4Address"] = host
		default:
			ep["ipv6Address"] = host
		}
		if ip != nil {
			svc["ipEndPoints"] = []map[string]any{ep}
		}
		if prefix := strings.TrimRight(u.Path, "/"); prefix != "" {
			svc["apiPrefix"] = u.Scheme + "://" + u.Host + prefix
		}
		services = append(services, svc)
	}
	prof := map[string]any{"nfInstanceId": reg.id, "nfType": reg.nfType, "nfStatus": "REGISTERED",
		"heartBeatTimer": int(s.cfg.Heartbeat.Seconds()), "plmnList": plmns, "nfServices": services}
	if reg.infoKey != "" {
		supis, gpsis := s.identityRanges(ctx)
		info := map[string]any{}
		if len(supis) > 0 {
			info["supiRanges"] = supis
		}
		if len(gpsis) > 0 && reg.nfType == "UDM" {
			info["gpsiRanges"] = gpsis
		}
		prof[reg.infoKey] = info
	}
	switch {
	case ip == nil:
		prof["fqdn"] = host
	case ip.To4() != nil:
		prof["ipv4Addresses"] = []string{host}
	default:
		prof["ipv6Addresses"] = []string{host}
	}
	return prof, nil
}

func (s *Server) nrfURL(id string) string {
	return strings.TrimRight(s.cfg.NRF, "/") + "/nnrf-nfm/v1/nf-instances/" + id
}

func (s *Server) nrfDo(ctx context.Context, id, method, ctype string, body any) (*http.Response, error) {
	var rdr *strings.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = strings.NewReader(string(b))
	} else {
		rdr = strings.NewReader("")
	}
	req, err := http.NewRequestWithContext(ctx, method, s.nrfURL(id), rdr)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", ctype)
	}
	req.Header.Set("User-Agent", "UDM-"+s.instanceID)
	return s.client.Do(req)
}

// register PUTs a profile and returns the heartbeat the NRF granted.
func (s *Server) register(ctx context.Context, reg nfReg) (time.Duration, error) {
	prof, err := s.nfProfile(ctx, reg)
	if err != nil {
		return 0, err
	}
	resp, err := s.nrfDo(ctx, reg.id, http.MethodPut, "application/json", prof)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return 0, fmt.Errorf("NRF answered %s", resp.Status)
	}
	hb := s.cfg.Heartbeat.Duration
	var granted struct {
		HeartBeatTimer int `json:"heartBeatTimer"`
	}
	if json.NewDecoder(resp.Body).Decode(&granted) == nil && granted.HeartBeatTimer > 0 {
		hb = time.Duration(granted.HeartBeatTimer) * time.Second
	}
	return hb, nil
}

// nrfLoop keeps every hosted NF registered: PUT until accepted, then
// heartbeats (PATCH), re-registering when the NRF forgets a profile, and
// deregistering on shutdown.
func (s *Server) nrfLoop() {
	defer close(s.done)
	regs := s.nfRegs()
	registered := map[string]bool{}
	wait := time.Second
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		next := s.cfg.Heartbeat.Duration
		for _, reg := range regs {
			if !registered[reg.id] {
				hb, err := s.register(ctx, reg)
				if err != nil {
					s.log.Warn("NRF registration failed", "nrf", s.cfg.NRF, "nf_type", reg.nfType, "err", err)
					wait = min(wait*2, 30*time.Second)
					next = min(next, wait)
					continue
				}
				s.log.Info("registered with the NRF", "nrf", s.cfg.NRF, "nf_type", reg.nfType, "instance", reg.id, "heartbeat", hb.String())
				registered[reg.id] = true
				next = min(next, hb)
				continue
			}
			patch := []map[string]any{{"op": "replace", "path": "/nfStatus", "value": "REGISTERED"}}
			resp, err := s.nrfDo(ctx, reg.id, http.MethodPatch, "application/json-patch+json", patch)
			switch {
			case err != nil:
				s.log.Warn("NRF heartbeat failed", "nf_type", reg.nfType, "err", err)
			case resp.StatusCode == http.StatusNotFound:
				resp.Body.Close()
				registered[reg.id] = false
				next = time.Second
				s.log.Warn("NRF lost a profile; registering again", "nf_type", reg.nfType)
			default:
				resp.Body.Close()
			}
		}
		cancel()
		select {
		case <-s.stop:
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			for _, reg := range regs {
				if registered[reg.id] {
					if resp, err := s.nrfDo(ctx, reg.id, http.MethodDelete, "", nil); err == nil {
						resp.Body.Close()
					}
				}
			}
			cancel()
			return
		case <-time.After(next):
		}
	}
}
