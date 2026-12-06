// Package zh implements the HSS side of Zh (TS 29.109) towards the
// Bootstrapping Server Function for Generic Bootstrapping Architecture.
package zh

import (
	"context"
	"fmt"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/core"
	d "lodestarnetworks.co.uk/hyperion/internal/diameter"
	"lodestarnetworks.co.uk/hyperion/internal/model"
)

// Zh serves the BSF.
type Zh struct{ c *core.Core }

// Register installs the handler.
func Register(c *core.Core) *Zh {
	h := &Zh{c: c}
	c.Node.Handle(d.AppSpec{ID: d.AppZh, Vendor: d.Vendor3GPP}, d.CmdMultimediaAuth, h.mar)
	return h
}

func (h *Zh) answer(req *d.Message) *d.Message {
	a := req.Answer()
	a.Add(d.VendorSpecificApplicationID.Group(d.VendorID.U32(d.Vendor3GPP), d.AuthApplicationID.U32(d.AppZh)))
	return a.Add(d.AuthSessionState.U32(1))
}

func (h *Zh) mar(ctx context.Context, p *d.Peer, req *d.Message) *d.Message {
	var sub *model.Subscriber
	var err error
	if impi := req.UserNameValue(); impi != "" {
		sub, err = h.c.Store.SubscriberByIMPI(ctx, impi)
		if err != nil {
			sub, err = h.c.Store.Subscriber(ctx, core.IMSIFromNAI(impi))
		}
	} else {
		sub, err = h.c.Store.SubscriberByIMPU(ctx, req.Str(d.PublicIdentity))
	}
	if err != nil {
		return h.answer(req).Experimental(d.Vendor3GPP, d.ExpErrorIMPIUnknown)
	}
	sub, mem, err := h.c.Load(ctx, sub.IMSI)
	if err != nil || !core.PeerAllowsMember(p, mem.ID) {
		return h.answer(req).Experimental(d.Vendor3GPP, d.ExpErrorIMPIUnknown)
	}
	if !mem.Services.GBA {
		return h.answer(req).Experimental(d.Vendor3GPP, d.ExpErrorNotAuthorized)
	}
	item := req.Find(d.SIPAuthDataItem)
	if az := item.Child(d.SIPAuthorization).Bytes(); len(az) == 30 {
		if err := h.c.Resync(ctx, sub, az[:16], az[16:]); err != nil {
			return h.answer(req).Experimental(d.Vendor3GPP, d.ExpAuthenticationDataUnavailable)
		}
	}
	avs, err := h.c.GenerateVectors(ctx, sub, 1, core.VecIMS, core.VectorOpts{OriginHost: req.OriginHostValue()})
	if err != nil {
		return h.answer(req).Experimental(d.Vendor3GPP, d.ExpAuthenticationDataUnavailable)
	}
	av := avs[0]
	identity := sub.IMS.IMPI
	if identity == "" {
		identity = sub.IMSI
	}
	a := h.answer(req).Result(d.ResultSuccess).Add(d.UserName.Str(identity), d.SIPNumberAuthItems.U32(1),
		d.SIPAuthDataItem.Group(d.SIPItemNumber.U32(1), d.SIPAuthenticationScheme.Str("Digest-AKAv1-MD5"),
			d.SIPAuthenticate.Raw(append(append([]byte(nil), av.RAND...), av.AUTN...)), d.SIPAuthorization.Raw(av.XRES),
			d.ConfidentialityKey.Raw(av.CK), d.IntegrityKey.Raw(av.IK)))
	guss := sub.UpdatedAt
	if ts := req.Find(d.GUSSTimestamp); ts == nil || ts.Time().Before(guss.Truncate(time.Second)) {
		a.Add(d.GBAUserSecSettings.Raw([]byte(fmt.Sprintf(
			`<?xml version="1.0" encoding="UTF-8"?><guss xmlns="uri:3gpp-gaa" id="%s"><bsfInfo><uiccType>GBA</uiccType><lifeTime>86400</lifeTime></bsfInfo><ussList/></guss>`,
			identity))), d.GUSSTimestamp.Time(guss))
	}
	return a
}
