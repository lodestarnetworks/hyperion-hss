package store

import (
	"context"
	"encoding/json"
	"fmt"

	"lodestarnetworks.co.uk/hyperion/internal/model"
)

// PlusCount is what PlusIdentities did (or would do) for one member.
type PlusCount struct {
	Subscribers int `json:"subscribers"` // subscribers with an identity rewritten
	Identities  int `json:"identities"`  // identities rewritten
	States      int `json:"states"`      // IMS serving states rewritten
	Failed      int `json:"failed,omitempty"`
}

// PlusReport is PlusIdentities' outcome by member.
type PlusReport struct {
	Applied  bool                  `json:"applied"`
	Members  map[string]*PlusCount `json:"members"`
	Problems []string              `json:"problems,omitempty"`
}

// PlusIdentities writes subscribers' number identities in E.164 with the
// '+': tel:447700900123 becomes tel:+447700900123 and
// sip:447700900123@domain becomes sip:+447700900123@domain, for each
// subscriber's own MSISDNs, and the IMS serving state's registrations
// follow. Other identities (sip:<imsi>@..., names) are left alone. With
// apply false nothing is written; with apply each change goes through the
// history like any edit, so it can be rolled back. member limits it to
// one member ("" for all).
func (s *Store) PlusIdentities(ctx context.Context, member string, apply bool) (*PlusReport, error) {
	rep := &PlusReport{Applied: apply, Members: map[string]*PlusCount{}}
	count := func(m string) *PlusCount {
		if rep.Members[m] == nil {
			rep.Members[m] = &PlusCount{}
		}
		return rep.Members[m]
	}
	var subs []*model.Subscriber
	var states []*model.IMSState
	numbers := map[string][]string{} // IMSI -> MSISDNs
	err := s.ExportDocs(ctx, func(kind, id string, body json.RawMessage) error {
		switch kind {
		case model.KindSubscriber:
			x := &model.Subscriber{}
			if err := json.Unmarshal(body, x); err != nil {
				return fmt.Errorf("subscriber %s: %w", id, err)
			}
			if member != "" && x.MemberID != member {
				return nil
			}
			nums := append([]string{x.MSISDN}, x.AMSISDNs...)
			numbers[x.IMSI] = nums
			n := 0
			for i := range x.IMS.IMPUs {
				if p := model.PlusIMPU(x.IMS.IMPUs[i].URI, nums...); p != x.IMS.IMPUs[i].URI {
					x.IMS.IMPUs[i].URI = p
					n++
				}
			}
			if n > 0 {
				c := count(x.MemberID)
				c.Subscribers++
				c.Identities += n
				subs = append(subs, x)
			}
		case model.KindIMSState:
			x := &model.IMSState{}
			if err := json.Unmarshal(body, x); err != nil {
				return fmt.Errorf("IMS state %s: %w", id, err)
			}
			states = append(states, x)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	var changedStates []*model.IMSState
	for _, st := range states {
		nums, ok := numbers[st.IMSI]
		if !ok || len(st.Registrations) == 0 {
			continue
		}
		regs := make(map[string]string, len(st.Registrations))
		changed := false
		for impu, state := range st.Registrations {
			p := model.PlusIMPU(impu, nums...)
			changed = changed || p != impu
			regs[p] = state
		}
		if changed {
			st.Registrations = regs
			count(st.MemberID).States++
			changedStates = append(changedStates, st)
		}
	}
	if !apply {
		return rep, nil
	}
	// The history names the rewrite unless the caller named an account.
	if _, ok := ctx.Value(actorKey{}).(string); !ok {
		ctx = WithActor(ctx, "plus-identities")
	}
	for _, x := range subs {
		if err := s.Put(ctx, x); err != nil {
			count(x.MemberID).Failed++
			if len(rep.Problems) < 20 {
				rep.Problems = append(rep.Problems, fmt.Sprintf("subscriber %s: %v", x.IMSI, err))
			}
		}
	}
	for _, st := range changedStates {
		if err := s.Put(ctx, st); err != nil {
			count(st.MemberID).Failed++
			if len(rep.Problems) < 20 {
				rep.Problems = append(rep.Problems, fmt.Sprintf("IMS state %s: %v", st.IMSI, err))
			}
		}
	}
	return rep, nil
}
