// Package swx implements the HSS side of SWx (TS 29.273 §8) towards the
// 3GPP AAA server for trusted/untrusted non-3GPP access (Wi-Fi calling,
// ePDG), with EAP-AKA and EAP-AKA' vector generation.
package swx

import (
	"context"
	"errors"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/core"
	d "lodestarnetworks.co.uk/hyperion/internal/diameter"
	"lodestarnetworks.co.uk/hyperion/internal/federation"
	"lodestarnetworks.co.uk/hyperion/internal/model"
	"lodestarnetworks.co.uk/hyperion/internal/s6a"
)

// SWx serves the 3GPP AAA server.
type SWx struct {
	c   *core.Core
	s6a *s6a.S6a
}

// Register installs the handlers.
func Register(c *core.Core, s *s6a.S6a) *SWx {
	h := &SWx{c: c, s6a: s}
	c.SWx = h
	app := d.AppSpec{ID: d.AppSWx, Vendor: d.Vendor3GPP}
	c.Node.Handle(app, d.CmdMultimediaAuth, h.mar)
	c.Node.Handle(app, d.CmdServerAssignment, h.sar)
	return h
}

func (h *SWx) answer(req *d.Message) *d.Message {
	a := req.Answer()
	a.Add(d.VendorSpecificApplicationID.Group(d.VendorID.U32(d.Vendor3GPP), d.AuthApplicationID.U32(d.AppSWx)))
	return a.Add(d.AuthSessionState.U32(1))
}

func (h *SWx) exp(req *d.Message, code uint32) *d.Message {
	return h.answer(req).Experimental(d.Vendor3GPP, code)
}

func (h *SWx) resolve(ctx context.Context, p *d.Peer, req *d.Message) (*model.Subscriber, *model.Member, *d.Message) {
	imsi := core.IMSIFromNAI(req.UserNameValue())
	sub, mem, err := h.c.LoadOrProvision(ctx, imsi, "SWx")
	if err != nil || !core.PeerAllowsMember(p, mem.ID) {
		return nil, nil, h.exp(req, d.ExpErrorUserUnknown)
	}
	if !sub.NonEPC || !mem.Services.NonEPC {
		return nil, nil, h.exp(req, d.ExpErrorUserNoNon3GPPSubscription)
	}
	return sub, mem, nil
}

func (h *SWx) visited(ctx context.Context, req *d.Message) string {
	vni := req.Str(d.VisitedNetworkIdentifier)
	if vni == "" {
		return ""
	}
	if m := h.c.Policy.MemberByRealm(ctx, vni); m != nil {
		return m.HomePLMN().String()
	}
	return "unknown:" + vni
}

func (h *SWx) mar(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
	sub, mem, fail := h.resolve(ctx, p, req)
	if fail != nil {
		return fail
	}
	if rat := req.U32(d.RATType); req.Has(d.RATType) && rat != 0 && rat != 2 && rat != 3 {
		return h.exp(req, d.ExpErrorRATTypeNotAllowed)
	}
	if v := h.visited(ctx, req); strings.HasPrefix(v, "unknown:") {
		return h.exp(req, d.ExpErrorRoamingNotAllowed)
	} else if dec := h.c.Policy.CheckAccess(ctx, sub, mem, v, federation.ServiceNonEPC); !dec.Allowed {
		return h.exp(req, d.ExpErrorRoamingNotAllowed)
	}
	item := req.Find(d.SIPAuthDataItem)
	scheme := item.Child(d.SIPAuthenticationScheme).String()
	typ := core.VecEAPAKA
	switch scheme {
	case "EAP-AKA'":
		typ = core.VecEAPAKAPrime
	case "EAP-AKA", "":
		scheme = "EAP-AKA"
	default:
		return h.exp(req, d.ExpErrorAuthSchemeNotSupported)
	}
	anid := req.Str(d.ANID)
	if typ == core.VecEAPAKAPrime && anid == "" {
		return h.answer(req).Result(d.ResultMissingAVP).Add(d.FailedAVP.Group(d.ANID.Str("")))
	}
	if az := item.Child(d.SIPAuthorization).Bytes(); len(az) == 30 {
		if err := h.c.Resync(ctx, sub, az[:16], az[16:]); err != nil {
			return h.exp(req, d.ExpAuthenticationDataUnavailable)
		}
	}
	avs, err := h.c.GenerateVectors(ctx, sub, int(req.U32(d.SIPNumberAuthItems)), typ, core.VectorOpts{NetworkName: anid, OriginHost: req.OriginHostValue()})
	if err != nil {
		if errors.Is(err, core.ErrNoKeys) {
			return h.exp(req, d.ExpAuthenticationDataUnavailable)
		}
		return h.answer(req).Result(d.ResultUnableToComply)
	}
	a := h.answer(req).Result(d.ResultSuccess).Add(d.UserName.Str(req.UserNameValue()), d.SIPNumberAuthItems.U32(uint32(len(avs))))
	for i, av := range avs {
		ck, ik := av.CK, av.IK
		if typ == core.VecEAPAKAPrime {
			ck, ik = av.CKPrime, av.IKPrime
		}
		a.Add(d.SIPAuthDataItem.Group(d.SIPItemNumber.U32(uint32(i+1)), d.SIPAuthenticationScheme.Str(scheme),
			d.SIPAuthenticate.Raw(append(append([]byte(nil), av.RAND...), av.AUTN...)), d.SIPAuthorization.Raw(av.XRES),
			d.ConfidentialityKey.Raw(ck), d.IntegrityKey.Raw(ik)))
	}
	return a
}

// Server-Assignment-Type values used on SWx.
const (
	satRegistration = 1
	satUserDereg    = 5
	satAdminDereg   = 8
	satAAAUserData  = 12
	satPGWUpdate    = 13
)

func (h *SWx) sar(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
	sub, mem, fail := h.resolve(ctx, p, req)
	if fail != nil {
		return fail
	}
	sat := req.U32(d.ServerAssignmentType)
	now := time.Now().UTC()
	a := h.answer(req).Result(d.ResultSuccess).Add(d.UserName.Str(req.UserNameValue()))
	switch sat {
	case satRegistration, satAAAUserData:
		if sat == satRegistration {
			h.c.UpdateEPSState(ctx, sub, func(st *model.EPSState) {
				st.AAAHost, st.AAARealm, st.AAAUpdatedAt = req.OriginHostValue(), req.OriginRealmValue(), &now
			})
		}
		ud, err := h.userData(ctx, sub, mem)
		if err != nil {
			return h.answer(req).Result(d.ResultUnableToComply)
		}
		a.Add(ud)
	case satUserDereg, satAdminDereg:
		h.c.UpdateEPSState(ctx, sub, func(st *model.EPSState) { st.AAAHost, st.AAARealm = "", "" })
	case satPGWUpdate:
		if mip := req.Find(d.MIP6AgentInfo); mip != nil {
			h.c.UpdateEPSState(ctx, sub, func(st *model.EPSState) {
				x := model.ActiveAPN{ContextID: req.U32(d.ContextIdentifier), APN: req.Str(d.ServiceSelection),
					PGWHost: mip.Path(d.MIPHomeAgentHost, d.DestinationHost).String(), PGWRealm: mip.Path(d.MIPHomeAgentHost, d.DestinationRealm).String()}
				if ip := mip.Child(d.MIPHomeAgentAddress).Address(); ip != nil {
					x.PGWAddress = ip.String()
				}
				replaced := false
				for i := range st.ActiveAPNs {
					if strings.EqualFold(st.ActiveAPNs[i].APN, x.APN) {
						st.ActiveAPNs[i], replaced = x, true
					}
				}
				if !replaced {
					st.ActiveAPNs = append(st.ActiveAPNs, x)
				}
			})
		}
	default:
		return h.exp(req, d.ExpErrorInAssignmentType)
	}
	return a
}

// userData builds Non-3GPP-User-Data (TS 29.273 §8.2.3.1).
func (h *SWx) userData(ctx context.Context, sub *model.Subscriber, mem *model.Member) (*d.AVP, error) {
	g := []*d.AVP{}
	if sub.MSISDN != "" {
		g = append(g, d.SubscriptionID.Group(d.SubscriptionIDType.U32(0), d.SubscriptionIDData.Str(sub.MSISDN)))
	}
	g = append(g, d.Non3GPPIPAccess.U32(0), d.Non3GPPIPAccessAPN.U32(0))
	g = append(g, d.AMBR.Group(d.MaxRequestedBandwidthUL.U32(clamp(sub.EPS.AMBRUL)), d.MaxRequestedBandwidthDL.U32(clamp(sub.EPS.AMBRDL))))
	if sub.EPS.ChargingCharacteristics != "" {
		g = append(g, d.ChargingCharacteristics.Str(sub.EPS.ChargingCharacteristics))
	}
	cfgs, defCtx, err := h.s6a.APNConfigurations(ctx, sub, mem, federation.Decision{Allowed: true})
	if err != nil {
		return nil, err
	}
	if defCtx != 0 {
		g = append(g, d.ContextIdentifier.U32(defCtx))
	}
	g = append(g, cfgs...)
	if sub.EPS.UEUsageType != nil {
		g = append(g, d.UEUsageType.U32(*sub.EPS.UEUsageType))
	}
	return d.Non3GPPUserData.Group(g...), nil
}

func clamp(v uint64) uint32 {
	if v > uint64(^uint32(0)) {
		return ^uint32(0)
	}
	return uint32(v)
}

// PPR-Flags bit requesting P-CSCF restoration (TS 29.273 §8.2.3.20).
const pprPCSCFRestoration = 1 << 3

// ErrNoAAA reports that no 3GPP AAA server holds a registration.
var ErrNoAAA = errors.New("swx: subscriber is not registered with a 3GPP AAA server")

// RestorePCSCF sends PPR with the P-CSCF Restoration Request flag to the
// AAA server serving the subscriber over untrusted Wi-Fi.
func (h *SWx) RestorePCSCF(ctx context.Context, imsi string) error {
	st, err := h.c.Store.EPSState(ctx, imsi)
	if err != nil || st == nil || st.AAAHost == "" {
		return ErrNoAAA
	}
	req := h.c.NewRequest(d.AppSWx, d.CmdPushProfile, st.AAAHost, st.AAARealm)
	req.Add(d.UserName.Str(imsi), d.PPRFlags.U32(pprPCSCFRestoration))
	ans, err := h.c.Send(ctx, "SWx-PPR", req)
	if err != nil {
		return err
	}
	if !ans.Succeeded() {
		code, _, _ := ans.ResultCodes()
		return &s6a.ProcedureError{Procedure: "SWx-PPR", Code: code}
	}
	return nil
}
