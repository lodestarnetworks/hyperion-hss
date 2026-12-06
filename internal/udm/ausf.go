package udm

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/auth"
	"lodestarnetworks.co.uk/hyperion/internal/core"
	"lodestarnetworks.co.uk/hyperion/internal/federation"
	"lodestarnetworks.co.uk/hyperion/internal/model"
)

// ausfCtx is one 5G-AKA authentication awaiting the AMF's confirmation.
type ausfCtx struct {
	imsi, member, snn string
	xresStar, kausf   []byte
	created           time.Time
}

type ausfStore struct {
	mu   sync.Mutex
	ctxs map[string]*ausfCtx
}

func (a *ausfStore) put(id string, c *ausfCtx) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ctxs == nil {
		a.ctxs = map[string]*ausfCtx{}
	}
	for k, v := range a.ctxs {
		if time.Since(v.created) > 5*time.Minute {
			delete(a.ctxs, k)
		}
	}
	a.ctxs[id] = c
}

func (a *ausfStore) take(id string) *ausfCtx {
	a.mu.Lock()
	defer a.mu.Unlock()
	c := a.ctxs[id]
	delete(a.ctxs, id)
	if c != nil && time.Since(c.created) > 5*time.Minute {
		return nil
	}
	return c
}

// derivedUUID gives each NF hosted by this UDM a stable instance id.
func derivedUUID(base, tag string) string {
	h := sha256.Sum256([]byte(base + "/" + tag))
	h[6] = h[6]&0x0f | 0x80 // version 8: custom
	h[8] = h[8]&0x3f | 0x80
	b := h[:16]
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// resolveUE resolves a SUPI or SUCI sent in a request body.
func (s *Server) resolveUE(ctx context.Context, ue, via string) (*model.Subscriber, *model.Member, int, string, string) {
	imsi, err := s.c.ResolveSUPI(ue)
	if err != nil {
		if errors.Is(err, core.ErrSUCIScheme) {
			return nil, nil, http.StatusNotImplemented, "UNSUPPORTED_PROTECTION_SCHEME", err.Error()
		}
		return nil, nil, http.StatusBadRequest, "MANDATORY_IE_INCORRECT", err.Error()
	}
	sub, mem, err := s.c.LoadOrProvision(ctx, imsi, via)
	if err != nil {
		return nil, nil, http.StatusNotFound, "USER_NOT_FOUND", "unknown or suspended subscriber"
	}
	if !allowed5G(sub, mem) {
		return nil, nil, http.StatusForbidden, "AUTHENTICATION_REJECTED", "subscription does not include 5G"
	}
	return sub, mem, 0, "", ""
}

// ueAuthenticate is Nausf_UEAuthentication_Authenticate (TS 29.509 §5.2.2.2):
// the AMF/SEAF starts 5G-AKA and receives RAND, AUTN and HXRES*.
func (s *Server) ueAuthenticate(w http.ResponseWriter, r *http.Request) {
	var in struct {
		SupiOrSuci         string `json:"supiOrSuci"`
		ServingNetworkName string `json:"servingNetworkName"`
		Resync             *struct {
			RAND string `json:"rand"`
			AUTS string `json:"auts"`
		} `json:"resynchronizationInfo"`
		PEI string `json:"pei"`
	}
	if err := readBody(r, &in); err != nil || in.SupiOrSuci == "" || in.ServingNetworkName == "" {
		problem(w, http.StatusBadRequest, "MANDATORY_IE_INCORRECT", "supiOrSuci and servingNetworkName are required")
		return
	}
	ctx := r.Context()
	sub, mem, status, cause, detail := s.resolveUE(ctx, in.SupiOrSuci, "Nausf")
	if status != 0 {
		problem(w, status, cause, detail)
		return
	}
	noteSUPI(r, sub.IMSI)
	plmn, ok := s.plmnOf(ctx, in.ServingNetworkName)
	if !ok {
		problem(w, http.StatusBadRequest, "MANDATORY_IE_INCORRECT", "malformed servingNetworkName")
		return
	}
	if dec := s.c.Policy.CheckAccess(ctx, sub, mem, plmn, federation.ServiceData); !dec.Allowed {
		problem(w, http.StatusForbidden, "SERVING_NETWORK_NOT_AUTHORIZED", dec.Reason)
		return
	}
	if sub.FiveG.AuthMethod == "EAP_AKA_PRIME" {
		problem(w, http.StatusNotImplemented, "AUTHENTICATION_REJECTED", "the built-in AUSF runs 5G-AKA; use an external AUSF with Nudm for EAP-AKA'")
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
	avs, err := s.c.GenerateVectors(ctx, sub, 1, core.Vec5G, core.VectorOpts{NetworkName: in.ServingNetworkName, OriginHost: "ausf:" + s.ausfID()})
	if err != nil {
		problem(w, http.StatusForbidden, "AUTHENTICATION_REJECTED", "no usable authentication keys")
		return
	}
	av := avs[0]
	id := newUUID()
	s.ausf.put(id, &ausfCtx{imsi: sub.IMSI, member: mem.ID, snn: in.ServingNetworkName, xresStar: av.XRESStar, kausf: av.KAUSF, created: time.Now()})
	now := time.Now().UTC()
	s.c.UpdateEPSState(ctx, sub, func(st *model.EPSState) {
		st.LastAuthAt, st.LastAuthPLMN, st.LastAuthHost = &now, plmn, "ausf:"+s.ausfID()
	})
	loc := s.apiRoot() + "/nausf-auth/v1/ue-authentications/" + id
	w.Header().Set("Location", loc)
	writeJSON(w, http.StatusCreated, map[string]any{
		"authType": "5G_AKA",
		"5gAuthData": map[string]string{"rand": hex.EncodeToString(av.RAND), "autn": hex.EncodeToString(av.AUTN),
			"hxresStar": hex.EncodeToString(auth.HXRESStar(av.RAND, av.XRESStar))},
		"_links":             map[string]any{"5g-aka": map[string]string{"href": loc + "/5g-aka-confirmation"}},
		"servingNetworkName": in.ServingNetworkName,
	})
}

// akaConfirm is Nausf_UEAuthentication_Authenticate 5G-AKA confirmation:
// RES* from the UE is compared with XRES*, and KSEAF goes to the SEAF.
func (s *Server) akaConfirm(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ResStar string `json:"resStar"`
	}
	if err := readBody(r, &in); err != nil {
		problem(w, http.StatusBadRequest, "MANDATORY_IE_INCORRECT", "malformed ConfirmationData")
		return
	}
	ac := s.ausf.take(r.PathValue("id"))
	if ac == nil {
		problem(w, http.StatusNotFound, "CONTEXT_NOT_FOUND", "no authentication context")
		return
	}
	noteSUPI(r, ac.imsi)
	ctx := r.Context()
	res, err := hex.DecodeString(in.ResStar)
	if err != nil || len(res) != len(ac.xresStar) || subtle.ConstantTimeCompare(res, ac.xresStar) != 1 {
		s.c.Emit(ctx, model.Event{Type: "auth.failure", IMSI: ac.imsi, MemberID: ac.member, Interface: "Nausf", Result: "RES* mismatch",
			Data: map[string]any{"serving_network": ac.snn}})
		writeJSON(w, http.StatusOK, map[string]any{"authResult": "AUTHENTICATION_FAILURE"})
		return
	}
	if sub, err := s.c.Store.Subscriber(ctx, ac.imsi); err == nil {
		now := time.Now().UTC()
		s.c.UpdateEPSState(ctx, sub, func(st *model.EPSState) { st.LastAuth5G = &now })
	}
	writeJSON(w, http.StatusOK, map[string]any{"authResult": "AUTHENTICATION_SUCCESS", "supi": "imsi-" + ac.imsi,
		"kseaf": hex.EncodeToString(auth.KSEAF(ac.kausf, ac.snn))})
}

// equipmentStatus is N5g-eir_EquipmentIdentityCheck_Get (TS 29.511 §5.2.2.2).
func (s *Server) equipmentStatus(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	pei := q.Get("pei")
	imei, ok := strings.CutPrefix(pei, "imei-")
	if !ok {
		if v, okSV := strings.CutPrefix(pei, "imeisv-"); okSV && len(v) == 16 {
			imei, ok = v[:14], true
		}
	}
	if !ok || len(imei) < 14 || strings.Trim(imei, "0123456789") != "" {
		problem(w, http.StatusBadRequest, "MANDATORY_IE_INCORRECT", "pei must be imei-<digits> or imeisv-<digits>")
		return
	}
	ctx := r.Context()
	imsi := strings.TrimPrefix(q.Get("supi"), "imsi-")
	member := ""
	if imsi != "" {
		noteSUPI(r, imsi)
		if m := s.c.Policy.MemberForIMSI(ctx, imsi); m != nil {
			member = m.ID
		}
	}
	status := s.c.EquipmentStatus(ctx, member, imei, imsi)
	if imsi != "" {
		s.c.SeenIMEI(ctx, imsi, imei, "", "5g-eir", status)
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": strings.ToUpper(status)})
}

func (s *Server) ausfID() string { return derivedUUID(s.instanceID, "AUSF") }
func (s *Server) eirID() string  { return derivedUUID(s.instanceID, "5G_EIR") }
