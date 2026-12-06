// Package sh implements the HSS side of the Sh interface (TS 29.328,
// TS 29.329) used by IMS application servers: UDR, PUR, SNR and
// HSS-initiated PNR.
package sh

import (
	"context"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/core"
	d "lodestarnetworks.co.uk/hyperion/internal/diameter"
	"lodestarnetworks.co.uk/hyperion/internal/ims"
	"lodestarnetworks.co.uk/hyperion/internal/model"
	"lodestarnetworks.co.uk/hyperion/internal/store"
)

// Data-Reference values (TS 29.328 §7.6).
const (
	RefRepositoryData        = 0
	RefIMSPublicIdentity     = 10
	RefIMSUserState          = 11
	RefSCSCFName             = 12
	RefInitialFilterCriteria = 13
	RefLocationInformation   = 14
	RefUserState             = 15
	RefChargingInformation   = 16
	RefMSISDN                = 17
	RefPSIActivation         = 18
	RefDSAI                  = 19
	RefTADSInformation       = 26
	RefSTNSR                 = 27
	RefUESRVCCCapability     = 28
	RefIMSI                  = 32
	RefIMSPrivateUserID      = 33
	RefIMEISV                = 34
)

var supportedRefs = []int{RefRepositoryData, RefIMSPublicIdentity, RefIMSUserState, RefSCSCFName, RefInitialFilterCriteria,
	RefLocationInformation, RefUserState, RefChargingInformation, RefMSISDN, RefTADSInformation, RefSTNSR,
	RefUESRVCCCapability, RefIMSI, RefIMSPrivateUserID, RefIMEISV, RefPSIActivation, RefDSAI}

var subscribableRefs = []int{RefRepositoryData, RefIMSUserState, RefSCSCFName, RefInitialFilterCriteria, RefPSIActivation, RefDSAI}

// dsaiPrefix stores DSAI values beside repository data (TS 29.328 §7.4.18).
const dsaiPrefix = "dsai:"

// maxRepositorySize bounds transparent data (DIAMETER_ERROR_TOO_MUCH_DATA).
const maxRepositorySize = 64 * 1024

// Sh serves application servers.
type Sh struct{ c *core.Core }

// Register installs the handlers.
func Register(c *core.Core) *Sh {
	h := &Sh{c: c}
	app := d.AppSpec{ID: d.AppSh, Vendor: d.Vendor3GPP}
	c.Node.Handle(app, d.CmdUserData, h.udr)
	c.Node.Handle(app, d.CmdProfileUpdate, h.pur)
	c.Node.Handle(app, d.CmdSubscribeNotifications, h.snr)
	c.Sh = h
	return h
}

func (h *Sh) answer(req *d.Message) *d.Message {
	a := req.Answer()
	a.Add(d.VendorSpecificApplicationID.Group(d.VendorID.U32(d.Vendor3GPP), d.AuthApplicationID.U32(d.AppSh)))
	return a.Add(d.AuthSessionState.U32(1))
}

func (h *Sh) exp(req *d.Message, code uint32) *d.Message {
	return h.answer(req).Experimental(d.Vendor3GPP, code)
}

// --- Sh-Data XML (TS 29.328 Annex D) -------------------------------------------

type xShData struct {
	XMLName     xml.Name          `xml:"Sh-Data"`
	PublicIDs   *xPublicIDs       `xml:"PublicIdentifiers,omitempty"`
	Repository  []xRepository     `xml:"RepositoryData"`
	IMSData     *xIMSData         `xml:"Sh-IMS-Data,omitempty"`
	PSUserState *xPSUserState     `xml:"PSUserState,omitempty"`
	Extension   *xShDataExtension `xml:"Sh-Data-Extension,omitempty"`
}

type xPublicIDs struct {
	IMSPublicIdentity []string `xml:"IMSPublicIdentity"`
	MSISDN            []string `xml:"MSISDN"`
}

type xRepository struct {
	ServiceIndication string `xml:"ServiceIndication"`
	SequenceNumber    uint32 `xml:"SequenceNumber"`
	ServiceData       *xRaw  `xml:"ServiceData,omitempty"`
}

type xRaw struct {
	Inner string `xml:",innerxml"`
}

type xIMSData struct {
	SCSCFName           string     `xml:"S-CSCFName,omitempty"`
	IFCs                *xIFCs     `xml:"IFCs,omitempty"`
	IMSUserState        *int       `xml:"IMSUserState,omitempty"`
	ChargingInformation *xCharging `xml:"ChargingInformation,omitempty"`
	PSIActivation       *int       `xml:"PSIActivation,omitempty"`
	DSAI                []xDSAI    `xml:"DSAI"`
}

// xDSAI is one dynamic service activation indication: 0 active, 1 inactive.
type xDSAI struct {
	Tag   string `xml:"DSAI-Tag"`
	Value int    `xml:"DSAI-Value"`
}

type xIFCs struct {
	Inner string `xml:",innerxml"`
}

type xCharging struct {
	PrimaryECF   string `xml:"PrimaryEventChargingFunctionName,omitempty"`
	SecondaryECF string `xml:"SecondaryEventChargingFunctionName,omitempty"`
	PrimaryCCF   string `xml:"PrimaryChargingCollectionFunctionName,omitempty"`
	SecondaryCCF string `xml:"SecondaryChargingCollectionFunctionName,omitempty"`
}

type xPSUserState struct {
	State int `xml:"PSUserState"`
}

type xShDataExtension struct {
	EPSLocation  *xEPSLocation  `xml:"EPSLocationInformation,omitempty"`
	EPSUserState *xEPSUserState `xml:"EPSUserState,omitempty"`
	IMSI         string         `xml:"IMSI,omitempty"`
	IMPI         string         `xml:"IMSPrivateUserIdentity,omitempty"`
	IMEISV       string         `xml:"IMEISV,omitempty"`
	STNSR        string         `xml:"STN-SR,omitempty"`
	UESRVCC      *int           `xml:"UE-SRVCC-Capability,omitempty"`
	TADS         *xTADS         `xml:"TADSInformation,omitempty"`
}

type xEPSLocation struct {
	MME struct {
		ECGI        string `xml:"E-UTRANCellGlobalId,omitempty"`
		TAI         string `xml:"TrackingAreaId,omitempty"`
		MMEName     string `xml:"MMEName,omitempty"`
		VisitedPLMN string `xml:"VisitedPLMNID,omitempty"`
		Age         *int   `xml:"AgeOfLocationInformation,omitempty"`
	} `xml:"MMELocationInformation"`
}

type xEPSUserState struct {
	MMEUserState int `xml:"MMEUserState>UserState"`
}

type xTADS struct {
	IMSVoiceOverPS int    `xml:"IMSVoiceOverPSSessionSupport"`
	RATType        uint32 `xml:"RATType"`
	LastActivity   string `xml:"LastUEActivityTime,omitempty"`
}

func (h *Sh) loader(ctx context.Context) ims.ProfileLoader {
	return func(id string) *model.IMSServiceProfile {
		if id == "" {
			return nil
		}
		p, err := store.Get[model.IMSServiceProfile](ctx, h.c.Store, id)
		if err != nil {
			return nil
		}
		return p
	}
}

type reqData struct {
	refs               []int
	serviceIndications []string
	identitySets       []int
	serverName         string
	requestedDomain    uint32
	dsaiTags           []string
}

// build renders Sh-Data for the requested data references.
func (h *Sh) build(ctx context.Context, sub *model.Subscriber, mem *model.Member, impu string, r reqData) (string, uint32) {
	out := xShData{}
	st, _ := h.c.Store.IMSState(ctx, sub.IMSI)
	eps, _ := h.c.Store.EPSState(ctx, sub.IMSI)
	ext := &xShDataExtension{}
	for _, ref := range r.refs {
		switch ref {
		case RefRepositoryData:
			for _, si := range r.serviceIndications {
				rep, err := store.Get[model.ShRepository](ctx, h.c.Store, model.NormalizeIMPU(impu)+"|"+si)
				if err != nil {
					continue
				}
				out.Repository = append(out.Repository, xRepository{ServiceIndication: si, SequenceNumber: rep.SequenceNumber, ServiceData: &xRaw{rep.Data}})
			}
			if len(out.Repository) == 0 {
				return "", d.ExpUserDataNotAvailable
			}
		case RefIMSPublicIdentity:
			if out.PublicIDs == nil {
				out.PublicIDs = &xPublicIDs{}
			}
			set := sub.IMS.IMPUs
			if slices.Contains(r.identitySets, 2) {
				set = ims.ImplicitSet(sub, impu)
			}
			for _, u := range set {
				if slices.Contains(r.identitySets, 1) && registeredState(st, u.URI) != "registered" {
					continue
				}
				out.PublicIDs.IMSPublicIdentity = append(out.PublicIDs.IMSPublicIdentity, u.URI)
			}
		case RefMSISDN:
			if out.PublicIDs == nil {
				out.PublicIDs = &xPublicIDs{}
			}
			out.PublicIDs.MSISDN = append(append(out.PublicIDs.MSISDN, sub.MSISDN), sub.AMSISDNs...)
		case RefIMSUserState:
			v := imsUserState(st, impu)
			h.imsData(&out).IMSUserState = &v
		case RefSCSCFName:
			if st != nil {
				h.imsData(&out).SCSCFName = st.SCSCFName
			}
		case RefInitialFilterCriteria:
			full := ims.Subscription(sub, ims.ImplicitSet(sub, impu), h.loader(ctx))
			h.imsData(&out).IFCs = &xIFCs{Inner: filterIFCs(full, r.serverName)}
		case RefChargingInformation:
			i := mem.IMS
			h.imsData(&out).ChargingInformation = &xCharging{i.PrimaryECF, i.SecondaryECF, i.PrimaryCCF, i.SecondaryCCF}
		case RefLocationInformation:
			if eps != nil && eps.MMEHost != "" {
				loc := &xEPSLocation{}
				loc.MME.MMEName, loc.MME.VisitedPLMN = eps.MMEHost, eps.VisitedPLMN
				if eps.MMEUpdatedAt != nil {
					age := int(time.Since(*eps.MMEUpdatedAt).Minutes())
					loc.MME.Age = &age
				}
				ext.EPSLocation = loc
			}
		case RefUserState:
			s := 0
			if eps != nil && eps.MMEHost != "" && !eps.PurgedMME {
				s = 1
			}
			ext.EPSUserState = &xEPSUserState{MMEUserState: s}
		case RefTADSInformation:
			t := &xTADS{IMSVoiceOverPS: 2}
			if eps != nil {
				t.RATType = eps.RATType
				if eps.IMSVoPS != nil {
					t.IMSVoiceOverPS = int(*eps.IMSVoPS)
				}
				if eps.MMEUpdatedAt != nil {
					t.LastActivity = eps.MMEUpdatedAt.Format(time.RFC3339)
				}
			}
			ext.TADS = t
		case RefSTNSR:
			ext.STNSR = sub.EPS.STNSR
		case RefUESRVCCCapability:
			if eps != nil && eps.UESRVCC != nil {
				v := 0
				if *eps.UESRVCC {
					v = 1
				}
				ext.UESRVCC = &v
			}
		case RefIMSI:
			ext.IMSI = sub.IMSI
		case RefIMSPrivateUserID:
			ext.IMPI = sub.IMS.IMPI
		case RefIMEISV:
			if eps != nil {
				ext.IMEISV = eps.IMEI + eps.SoftwareVersion
			}
		case RefPSIActivation:
			u, _ := sub.IMPUFor(impu)
			if u == nil || !u.PSI {
				return "", d.ExpErrorOperationNotAllowed
			}
			v := 1
			if u.PSIInactive {
				v = 0
			}
			h.imsData(&out).PSIActivation = &v
		case RefDSAI:
			key := model.NormalizeIMPU(impu)
			tags := r.dsaiTags
			if len(tags) == 0 {
				reps, _, _ := store.List[model.ShRepository](ctx, h.c.Store, store.Filter{Member: sub.MemberID, Search: key})
				for _, rep := range reps {
					if t, ok := strings.CutPrefix(rep.ServiceIndication, dsaiPrefix); ok && rep.IMPU == key {
						tags = append(tags, t)
					}
				}
			}
			for _, t := range tags {
				v := 0
				if rep, err := store.Get[model.ShRepository](ctx, h.c.Store, key+"|"+dsaiPrefix+t); err == nil && rep.Data == "1" {
					v = 1
				}
				h.imsData(&out).DSAI = append(h.imsData(&out).DSAI, xDSAI{Tag: t, Value: v})
			}
		default:
			return "", d.ExpErrorUserDataNotRecognized
		}
	}
	if *ext != (xShDataExtension{}) {
		out.Extension = ext
	}
	b, err := xml.Marshal(out)
	if err != nil {
		return "", d.ResultUnableToComply
	}
	return xml.Header + string(b), 0
}

func (h *Sh) imsData(x *xShData) *xIMSData {
	if x.IMSData == nil {
		x.IMSData = &xIMSData{}
	}
	return x.IMSData
}

func registeredState(st *model.IMSState, impu string) string {
	return st.Registration(impu)
}

// imsUserState maps to TS 29.328 tIMSUserState: 0 NOT_REGISTERED,
// 1 REGISTERED, 2 REGISTERED_UNREG_SERVICES, 3 AUTHENTICATION_PENDING.
func imsUserState(st *model.IMSState, impu string) int {
	switch registeredState(st, impu) {
	case "registered":
		return 1
	case "unregistered":
		return 2
	}
	if st != nil && st.SCSCFName != "" {
		return 3
	}
	return 0
}

// filterIFCs extracts the InitialFilterCriteria elements, keeping only those
// addressed to the requesting AS when serverName is given.
func filterIFCs(subscriptionXML, serverName string) string {
	var out strings.Builder
	rest := subscriptionXML
	for {
		i := strings.Index(rest, "<InitialFilterCriteria>")
		if i < 0 {
			break
		}
		j := strings.Index(rest[i:], "</InitialFilterCriteria>")
		if j < 0 {
			break
		}
		elem := rest[i : i+j+len("</InitialFilterCriteria>")]
		if serverName == "" || strings.Contains(elem, "<ServerName>"+serverName+"</ServerName>") {
			out.WriteString(elem)
		}
		rest = rest[i+j:]
	}
	return out.String()
}

// resolve finds the subscriber from User-Identity (Public-Identity or MSISDN).
func (h *Sh) resolve(ctx context.Context, p *d.Peer, req *d.Message) (*model.Subscriber, *model.Member, string, uint32) {
	ui := req.Find(d.UserIdentity)
	impu := ui.Child(d.PublicIdentity).String()
	var sub *model.Subscriber
	var err error
	if impu != "" {
		sub, err = h.c.Store.SubscriberByIMPU(ctx, impu)
	} else if ms := ui.Child(d.MSISDN).Bytes(); len(ms) > 0 {
		sub, err = h.c.Store.SubscriberByMSISDN(ctx, core.DecodeTBCD(ms))
	} else {
		return nil, nil, "", d.ExpErrorUserUnknown
	}
	if err != nil {
		return nil, nil, "", d.ExpErrorUserUnknown
	}
	sub, mem, err := h.c.Load(ctx, sub.IMSI)
	if err != nil || !core.PeerAllowsMember(p, mem.ID) {
		return nil, nil, "", d.ExpErrorUserUnknown
	}
	if impu == "" && len(sub.IMS.IMPUs) > 0 {
		impu = sub.IMS.IMPUs[0].URI
	}
	return sub, mem, impu, 0
}

func readReq(req *d.Message) reqData {
	r := reqData{serverName: req.Str(d.ServerName), requestedDomain: req.U32(d.RequestedDomain)}
	for _, a := range req.FindAll(d.DataReference) {
		r.refs = append(r.refs, int(a.Uint32()))
	}
	for _, a := range req.FindAll(d.ServiceIndication) {
		r.serviceIndications = append(r.serviceIndications, string(a.Data))
	}
	for _, a := range req.FindAll(d.IdentitySet) {
		r.identitySets = append(r.identitySets, int(a.Uint32()))
	}
	for _, a := range req.FindAll(d.DSAITag) {
		r.dsaiTags = append(r.dsaiTags, string(a.Data))
	}
	return r
}

// --- UDR/UDA ---------------------------------------------------------------------

func (h *Sh) udr(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
	sub, mem, impu, code := h.resolve(ctx, p, req)
	if code != 0 {
		return h.exp(req, code)
	}
	r := readReq(req)
	if len(r.refs) == 0 {
		return h.answer(req).Result(d.ResultMissingAVP)
	}
	for _, ref := range r.refs {
		if !slices.Contains(supportedRefs, ref) {
			return h.exp(req, d.ExpErrorUserDataNotRecognized)
		}
	}
	if slices.Contains(r.refs, RefLocationInformation) && req.U32(d.CurrentLocation) == 1 && h.c.S6a != nil {
		lctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		_ = h.c.S6a.PushSubscription(lctx, sub.IMSI) // refresh serving node data
		cancel()
	}
	data, code := h.build(ctx, sub, mem, impu, r)
	if code != 0 {
		if code == d.ResultUnableToComply {
			return h.answer(req).Result(code)
		}
		return h.exp(req, code)
	}
	h.c.Metrics.Series.Add("sh", 1)
	return h.answer(req).Result(d.ResultSuccess).Add(d.ShUserData.Raw([]byte(data)))
}

// --- PUR/PUA (Sh-Update) --------------------------------------------------------------

type xUpdate struct {
	Repository []struct {
		ServiceIndication string `xml:"ServiceIndication"`
		SequenceNumber    uint32 `xml:"SequenceNumber"`
		ServiceData       *xRaw  `xml:"ServiceData"`
	} `xml:"RepositoryData"`
	IMSData *struct {
		PSIActivation *int    `xml:"PSIActivation"`
		DSAI          []xDSAI `xml:"DSAI"`
	} `xml:"Sh-IMS-Data"`
}

func (h *Sh) pur(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
	sub, _, impu, code := h.resolve(ctx, p, req)
	if code != 0 {
		return h.exp(req, code)
	}
	refs := readReq(req).refs
	if len(refs) == 0 {
		refs = []int{RefRepositoryData}
	}
	for _, ref := range refs {
		if ref != RefRepositoryData && ref != RefPSIActivation && ref != RefDSAI {
			return h.exp(req, d.ExpErrorUserDataCannotBeModified)
		}
	}
	raw := req.Find(d.ShUserData).Bytes()
	if len(raw) > maxRepositorySize {
		return h.exp(req, d.ExpErrorTooMuchData)
	}
	var upd xUpdate
	if err := xml.Unmarshal(raw, &upd); err != nil {
		return h.exp(req, d.ExpErrorUserDataNotRecognized)
	}
	key := model.NormalizeIMPU(impu)
	if slices.Contains(refs, RefPSIActivation) || slices.Contains(refs, RefDSAI) {
		if upd.IMSData == nil {
			return h.exp(req, d.ExpErrorUserDataNotRecognized)
		}
		if slices.Contains(refs, RefPSIActivation) && upd.IMSData.PSIActivation != nil {
			u, _ := sub.IMPUFor(impu)
			if u == nil || !u.PSI {
				return h.exp(req, d.ExpErrorOperationNotAllowed)
			}
			u.PSIInactive = *upd.IMSData.PSIActivation == 0
			if err := h.c.Store.Put(store.WithActor(ctx, "sh:"+req.OriginHostValue()), sub); err != nil {
				return h.answer(req).Result(d.ResultUnableToComply)
			}
			go h.notify(context.Background(), sub, RefPSIActivation, "", req.OriginHostValue())
		}
		if slices.Contains(refs, RefDSAI) {
			for _, x := range upd.IMSData.DSAI {
				rep := &model.ShRepository{IMPU: key, MemberID: sub.MemberID, ServiceIndication: dsaiPrefix + x.Tag, Data: strconv.Itoa(x.Value)}
				if err := h.c.Store.Put(ctx, rep); err != nil {
					return h.answer(req).Result(d.ResultUnableToComply)
				}
				go h.notify(context.Background(), sub, RefDSAI, x.Tag, req.OriginHostValue())
			}
		}
		if !slices.Contains(refs, RefRepositoryData) {
			return h.answer(req).Result(d.ResultSuccess)
		}
	}
	if len(upd.Repository) == 0 {
		return h.exp(req, d.ExpErrorUserDataNotRecognized)
	}
	for _, r := range upd.Repository {
		cur, err := store.Get[model.ShRepository](ctx, h.c.Store, key+"|"+r.ServiceIndication)
		exists := err == nil
		switch {
		case !exists && r.ServiceData == nil:
			return h.exp(req, d.ExpErrorTransparentDataOutOfSync)
		case !exists:
			if r.SequenceNumber != 0 {
				return h.exp(req, d.ExpErrorTransparentDataOutOfSync)
			}
			cur = &model.ShRepository{IMPU: key, MemberID: sub.MemberID, ServiceIndication: r.ServiceIndication}
		default:
			want := cur.SequenceNumber + 1
			if want > 65535 {
				want = 1
			}
			if r.SequenceNumber != want {
				return h.exp(req, d.ExpErrorTransparentDataOutOfSync)
			}
		}
		if r.ServiceData == nil {
			if err := h.c.Store.Delete(ctx, cur); err != nil {
				return h.answer(req).Result(d.ResultUnableToComply)
			}
		} else {
			cur.SequenceNumber, cur.Data = r.SequenceNumber, r.ServiceData.Inner
			if err := h.c.Store.Put(ctx, cur); err != nil {
				return h.answer(req).Result(d.ResultUnableToComply)
			}
		}
		go h.notify(context.Background(), sub, RefRepositoryData, r.ServiceIndication, req.OriginHostValue())
	}
	return h.answer(req).Result(d.ResultSuccess)
}

// --- SNR/SNA ---------------------------------------------------------------------------

func (h *Sh) snr(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
	sub, mem, impu, code := h.resolve(ctx, p, req)
	if code != 0 {
		return h.exp(req, code)
	}
	r := readReq(req)
	for _, ref := range r.refs {
		if !slices.Contains(subscribableRefs, ref) {
			return h.exp(req, d.ExpErrorSubsDataAbsent)
		}
	}
	host, realm := req.OriginHostValue(), req.OriginRealmValue()
	id := hex.EncodeToString([]byte(model.NormalizeIMPU(impu) + "|" + strings.ToLower(host)))
	if req.U32(d.SubsReqType) == 1 { // Unsubscribe
		if s, err := store.Get[model.ShSubscription](ctx, h.c.Store, id); err == nil {
			_ = h.c.Store.Delete(ctx, s)
		}
		return h.answer(req).Result(d.ResultSuccess)
	}
	expiry := time.Now().Add(24 * time.Hour)
	if e := req.Find(d.ExpiryTime); e != nil && e.Time().After(time.Now()) && e.Time().Before(time.Now().Add(30*24*time.Hour)) {
		expiry = e.Time()
	}
	s := &model.ShSubscription{ID: id, IMPU: model.NormalizeIMPU(impu), MemberID: sub.MemberID, ASHost: host, ASRealm: realm,
		DataReferences: r.refs, ServiceIndications: r.serviceIndications, Expiry: expiry}
	if err := h.c.Store.Put(ctx, s); err != nil {
		return h.answer(req).Result(d.ResultUnableToComply)
	}
	a := h.answer(req).Result(d.ResultSuccess).Add(d.ExpiryTime.Time(expiry))
	if req.U32(d.SendDataIndication) == 1 {
		if data, c := h.build(ctx, sub, mem, impu, r); c == 0 {
			a.Add(d.ShUserData.Raw([]byte(data)))
		}
	}
	return a
}

// --- PNR (HSS-initiated) -------------------------------------------------------------

// NotifyChange pushes changed data to subscribed application servers.
func (h *Sh) NotifyChange(ctx context.Context, sub *model.Subscriber, dataRef int, serviceIndication string) {
	h.notify(ctx, sub, dataRef, serviceIndication, "")
}

func (h *Sh) notify(ctx context.Context, sub *model.Subscriber, dataRef int, si, skipHost string) {
	subs, _, err := store.List[model.ShSubscription](ctx, h.c.Store, store.Filter{Member: sub.MemberID})
	if err != nil {
		return
	}
	mem, err := h.c.Policy.Member(ctx, sub.MemberID)
	if err != nil {
		return
	}
	for _, s := range subs {
		if !ims.HasIMPU(sub, s.IMPU) || !slices.Contains(s.DataReferences, dataRef) || strings.EqualFold(s.ASHost, skipHost) {
			continue
		}
		if time.Now().After(s.Expiry) {
			_ = h.c.Store.Delete(ctx, s)
			continue
		}
		if dataRef == RefRepositoryData && !slices.Contains(s.ServiceIndications, si) {
			continue
		}
		r := reqData{refs: []int{dataRef}}
		if si != "" {
			r.serviceIndications = []string{si}
		}
		data, code := h.build(ctx, sub, mem, s.IMPU, r)
		if code != 0 && dataRef != RefRepositoryData {
			continue
		}
		if code != 0 { // repository data deleted: notify with sequence only
			data = xml.Header + fmt.Sprintf("<Sh-Data><RepositoryData><ServiceIndication>%s</ServiceIndication><SequenceNumber>0</SequenceNumber></RepositoryData></Sh-Data>", si)
		}
		pnr := h.c.NewRequest(d.AppSh, d.CmdPushNotification, s.ASHost, s.ASRealm)
		pnr.Add(d.UserIdentity.Group(d.PublicIdentity.Str(s.IMPU)), d.ShUserData.Raw([]byte(data)))
		sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		if _, err := h.c.Send(sctx, "PNR", pnr); err != nil {
			h.c.Log.Debug("Push-Notification failed", "as", s.ASHost, "err", err)
		}
		cancel()
	}
}
