package core

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"sync"

	"lodestarnetworks.co.uk/hyperion/internal/model"
	"lodestarnetworks.co.uk/hyperion/internal/store"
)

var provisionMu sync.Mutex

// LoadOrProvision resolves a subscriber like Load and, for an unknown IMSI
// whose card is in a member's SIM inventory with keys, creates the
// subscription from the member's auto-provisioning template. It runs on
// the first authentication request, so new SIMs work as soon as they are
// inserted.
func (c *Core) LoadOrProvision(ctx context.Context, imsi, via string) (*model.Subscriber, *model.Member, error) {
	sub, mem, err := c.Load(ctx, imsi)
	if !errors.Is(err, ErrUnknownUser) || sub != nil || imsi == "" {
		return sub, mem, err
	}
	card, cerr := store.Get[model.SIMCard](ctx, c.Store, imsi)
	if cerr != nil {
		return nil, nil, err
	}
	mem, merr := c.Policy.Member(ctx, card.MemberID)
	if merr != nil || !mem.AutoProvision.Enabled || !mem.Active() {
		return nil, nil, err
	}
	provisionMu.Lock()
	defer provisionMu.Unlock()
	if s, m, e := c.Load(ctx, imsi); e == nil || !errors.Is(e, ErrUnknownUser) || s != nil {
		return s, m, e
	}
	if _, kerr := c.Store.GetSecrets(ctx, imsi); kerr != nil {
		return nil, nil, err
	}
	sub, perr := c.provision(ctx, mem, card, via)
	if perr != nil {
		c.Log.Warn("auto-provisioning failed", "imsi", imsi, "member", mem.ID, "err", perr)
		return nil, nil, err
	}
	return sub, mem, nil
}

func (c *Core) provision(ctx context.Context, mem *model.Member, card *model.SIMCard, via string) (*model.Subscriber, error) {
	ap := mem.AutoProvision
	if mem.MaxSubscribers > 0 {
		if _, n, _ := store.List[model.Subscriber](ctx, c.Store, store.Filter{Member: mem.ID, Limit: 1}); n >= mem.MaxSubscribers {
			return nil, fmt.Errorf("member %s has reached its limit of %d subscribers", mem.ID, mem.MaxSubscribers)
		}
	}
	label := ap.Label
	if label == "" {
		label = "Auto provisioned"
	}
	sub := &model.Subscriber{
		IMSI: card.IMSI, MemberID: mem.ID, ICCID: card.ICCID, Test: ap.Test, Label: label,
		Auth:        model.AuthProfile{Algorithm: card.Algorithm, AMF: card.AMF, OPType: card.OPType, KeySet: true},
		EPS:         model.EPSProfile{Enabled: len(ap.APNs) > 0, APNs: append([]string(nil), ap.APNs...), DefaultAPN: ap.DefaultAPN},
		SMS:         model.SMSProfile{Enabled: ap.SMS},
		IMS:         model.IMSProfile{Enabled: ap.IMS, ServiceProfileID: ap.IMSProfile},
		FiveG:       model.FiveGProfile{Enabled: ap.FiveG},
		SIM:         &model.SIMInfo{Vendor: card.Vendor, Batch: card.Batch, ESIM: card.ESIM},
		UsagePolicy: ap.UsagePolicy,
	}
	if sub.Auth.OPType == "" {
		sub.Auth.OPType = "opc"
	}
	if ap.CircuitSwitched {
		sub.EPS.NetworkAccessMode = "packet_and_circuit"
	}
	if ap.AllocateMSISDN {
		n, err := c.NextMSISDN(ctx, mem)
		if err != nil {
			return nil, err
		}
		sub.MSISDN = n
	}
	model.ApplyDefaults(sub, mem)
	if err := c.Policy.ValidateSubscriber(ctx, sub, mem); err != nil {
		return nil, err
	}
	if err := c.Store.Put(store.WithActor(ctx, "auto-provision"), sub); err != nil {
		return nil, err
	}
	c.Audit(ctx, "auto-provision", mem.ID, "create", "subscriber", sub.IMSI, "first authentication over "+via)
	c.Log.Info("subscriber auto-provisioned", "imsi", sub.IMSI, "member", mem.ID, "msisdn", sub.MSISDN, "via", via)
	c.Emit(ctx, model.Event{Type: "subscriber.provisioned", IMSI: sub.IMSI, MemberID: mem.ID, Interface: via,
		Data: map[string]any{"msisdn": sub.MSISDN, "iccid": sub.ICCID}})
	return sub, nil
}

// NextMSISDN returns the lowest unused number in the member's mobile
// number ranges.
func (c *Core) NextMSISDN(ctx context.Context, mem *model.Member) (string, error) {
	used := map[string]bool{}
	for off := 0; ; off += 1000 {
		subs, total, err := store.List[model.Subscriber](ctx, c.Store, store.Filter{Member: mem.ID, Limit: 1000, Offset: off})
		if err != nil {
			return "", err
		}
		for _, s := range subs {
			used[s.MSISDN] = true
			for _, a := range s.AMSISDNs {
				used[a] = true
			}
		}
		if off+1000 >= total {
			break
		}
	}
	for _, r := range mem.NumberRanges {
		if r.Service != "" && r.Service != "mobile" || len(r.Start) != len(r.End) {
			continue
		}
		lo, err1 := strconv.ParseUint(r.Start, 10, 64)
		hi, err2 := strconv.ParseUint(r.End, 10, 64)
		if err1 != nil || err2 != nil || hi < lo {
			continue
		}
		for n := lo; n <= hi; n++ {
			cand := fmt.Sprintf("%0*d", len(r.Start), n)
			if used[cand] {
				continue
			}
			if _, err := c.Store.SubscriberByMSISDN(ctx, cand); errors.Is(err, store.ErrNotFound) {
				return cand, nil
			}
		}
	}
	return "", fmt.Errorf("member %s has no free number in its mobile ranges", mem.ID)
}
