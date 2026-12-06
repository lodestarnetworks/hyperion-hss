package api

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"lodestarnetworks.co.uk/hyperion/internal/federation"
	"lodestarnetworks.co.uk/hyperion/internal/gsup"
	"lodestarnetworks.co.uk/hyperion/internal/model"
	"lodestarnetworks.co.uk/hyperion/internal/store"
)

func validateChargingRule(_ context.Context, v *model.ChargingRule) error {
	var probs []string
	if v.Name == "" {
		probs = append(probs, "name is required")
	}
	if v.QCI < 1 || v.QCI > 254 {
		probs = append(probs, "qci must be 1 to 254")
	}
	if v.ARPPriority < 1 || v.ARPPriority > 15 {
		probs = append(probs, "arp_priority must be 1 to 15")
	}
	for i, f := range v.Flows {
		if !strings.HasPrefix(f.Description, "permit ") {
			probs = append(probs, fmt.Sprintf("flow %d must be an IPFilterRule starting with permit", i+1))
		}
		switch f.Direction {
		case "", "downlink", "uplink", "bidirectional":
		default:
			probs = append(probs, "flow direction must be downlink, uplink or bidirectional")
		}
	}
	if len(probs) > 0 {
		return &federation.ValidationError{Problems: probs}
	}
	return nil
}

// subscriberSessions lists the Gx and Rx policy sessions of a subscriber.
func (s *Server) subscriberSessions(w http.ResponseWriter, r *http.Request, p *Principal) {
	sub, err := s.scopedSubscriber(r, p)
	if err != nil {
		s.fail(w, err)
		return
	}
	ctx := r.Context()
	gx, _, err := store.List[model.PolicySession](ctx, s.c.Store, store.Filter{Member: sub.MemberID, Search: sub.IMSI, Limit: 50})
	if err != nil {
		s.fail(w, err)
		return
	}
	rx, _, _ := store.List[model.RxSession](ctx, s.c.Store, store.Filter{Member: sub.MemberID, Search: sub.IMSI, Limit: 100})
	writeJSON(w, 200, map[string]any{"gx": nz(gx), "rx": nz(rx)})
}

// interfaces reports the 2G/3G, 5G and policy interfaces.
func (s *Server) interfaces(w http.ResponseWriter, r *http.Request, p *Principal) {
	cfg := s.c.Cfg
	out := map[string]any{}
	g := map[string]any{"enabled": cfg.GSUP.Enabled, "listen": cfg.GSUP.Listen, "unit_name": cfg.GSUP.UnitName, "peers": []gsup.PeerInfo{},
		"smsc_routes": nz(cfg.GSUP.SMSCRoutes), "default_smsc": cfg.GSUP.DefaultSMSC}
	if srv, ok := s.c.GSUP.(interface{ Peers() []gsup.PeerInfo }); ok {
		g["peers"] = srv.Peers()
	}
	if srv, ok := s.c.GSUP.(interface{ USSDSessions() int }); ok {
		g["ussd_sessions"] = srv.USSDSessions()
	}
	out["gsup"] = g
	u := map[string]any{"enabled": cfg.FiveG.UDM.Enabled, "listen": cfg.FiveG.UDM.Listen, "api_root": cfg.FiveG.UDM.APIRoot, "nrf": cfg.FiveG.UDM.NRF,
		"home_network_keys": len(cfg.FiveG.HNKeys), "ausf": cfg.FiveG.UDM.AUSF, "eir": cfg.FiveG.UDM.EIR}
	if srv, ok := s.c.UDM.(interface{ InstanceID() string }); ok {
		u["nf_instance_id"] = srv.InstanceID()
	}
	out["udm"] = u
	f := store.Filter{Limit: 1}
	if p.Member != "" {
		f.Member = p.Member
	}
	_, gxN, _ := store.List[model.PolicySession](r.Context(), s.c.Store, f)
	_, rxN, _ := store.List[model.RxSession](r.Context(), s.c.Store, f)
	out["pcrf"] = map[string]any{"enabled": cfg.PCRF.Enabled, "gx_sessions": gxN, "rx_sessions": rxN, "uplink_flow_mode": cfg.PCRF.UplinkFlowMode,
		"audio_qci": cfg.PCRF.AudioQCI, "video_qci": cfg.PCRF.VideoQCI, "emergency_apns": cfg.PCRF.EmergencyAPNs}
	if s.Bus != nil {
		out["events"] = s.Bus.Stats()
	}
	writeJSON(w, 200, out)
}
