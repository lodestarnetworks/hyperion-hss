package hss

import (
	"context"
	"strings"
	"testing"

	d "lodestarnetworks.co.uk/hyperion/internal/diameter"
	"lodestarnetworks.co.uk/hyperion/internal/model"
)

// A subscriber provisioned with the VectorCore template's spelling
// (sip:447700900001@d, tel:447700900001), served by an IMS core that writes
// numbers with the '+' (Hyperion IMS looks a terminating number up as
// tel:+<E.164>). Registration state and the implicit set follow either
// spelling: LIR finds the user registered, Sh reports it, and an
// UNREGISTERED_USER assignment does not undo the registration.
func TestCxShNumberSpelling(t *testing.T) {
	s := startHSS(t)
	ctx := context.Background()
	const domain = "ims.mnc070.mcc999.3gppnetwork.org"
	const scscf = "sip:scscf.ims.mnc070.mcc999.3gppnetwork.org:6060"
	impi := "999700000000001@" + domain
	sub, err := s.Core.Store.Subscriber(ctx, "999700000000001")
	if err != nil {
		t.Fatal(err)
	}
	sub.IMS.IMPUs = []model.IMPU{
		{URI: "sip:999700000000001@" + domain, ImplicitSet: 1, Barred: true},
		{URI: "sip:447700900001@" + domain, ImplicitSet: 1},
		{URI: "tel:447700900001", ImplicitSet: 1},
		{URI: "sip:desk-447700900001@" + domain, ImplicitSet: 2}, // registered on its own
	}
	if err := s.Core.Store.Put(ctx, sub); err != nil {
		t.Fatal(err)
	}
	cscf := newElement(t, s, "scscf."+domain, domain, map[d.AppSpec][]uint32{{ID: d.AppCx, Vendor: 10415}: {d.CmdRegistrationTermination, d.CmdPushProfile}})
	code := func(m *d.Message) uint32 { c, _, _ := m.ResultCodes(); return c }
	lir := func(impu string) *d.Message {
		return cscf.send(t, d.AppCx, d.CmdLocationInfo, domain, d.PublicIdentity.Str(impu))
	}
	registered := func(when string) {
		t.Helper()
		for _, impu := range []string{"tel:+447700900001", "sip:+447700900001@" + domain, "tel:447700900001", "sip:447700900001@" + domain} {
			if a := lir(impu); code(a) != d.ResultSuccess || a.Str(d.ServerName) != scscf {
				t.Fatalf("%s: LIA for %s = %d %q, want the registered answer", when, impu, code(a), a.Str(d.ServerName))
			}
		}
		if a := lir("sip:desk-447700900001@" + domain); code(a) == d.ResultSuccess {
			t.Fatalf("%s: the second implicit set is registered too", when)
		}
	}

	// The S-CSCF registers the '+' spelling: only that implicit set.
	saa := cscf.send(t, d.AppCx, d.CmdServerAssignment, domain, d.UserName.Str(impi), d.PublicIdentity.Str("sip:+447700900001@"+domain),
		d.ServerName.Str(scscf), d.ServerAssignmentType.U32(1), d.UserDataAlreadyAvailable.U32(0))
	xml := string(saa.Find(d.CxUserData).Bytes())
	if code(saa) != d.ResultSuccess || !strings.Contains(xml, "tel:447700900001") || strings.Contains(xml, "desk-447700900001") {
		t.Fatalf("SAA for the '+' spelling (%d):\n%s", code(saa), xml)
	}
	registered("after registration")

	as := newElement(t, s, "mmtel."+domain, domain, map[d.AppSpec][]uint32{{ID: d.AppSh, Vendor: 10415}: {d.CmdPushNotification}})
	for _, impu := range []string{"sip:+447700900001@" + domain, "tel:+447700900001"} {
		uda := as.send(t, d.AppSh, d.CmdUserData, domain, d.UserIdentity.Group(d.PublicIdentity.Str(impu)), d.DataReference.U32(11))
		if body := string(uda.Find(d.ShUserData).Bytes()); !strings.Contains(body, "<IMSUserState>1</IMSUserState>") {
			t.Fatalf("Sh user state for %s:\n%s", impu, body)
		}
	}

	// A terminating request for the '+' spelling that the S-CSCF holds no
	// binding for: UNREGISTERED_USER leaves a registered user registered.
	if a := cscf.send(t, d.AppCx, d.CmdServerAssignment, domain, d.PublicIdentity.Str("tel:+447700900001"),
		d.ServerName.Str(scscf), d.ServerAssignmentType.U32(3), d.UserDataAlreadyAvailable.U32(0)); code(a) != d.ResultSuccess {
		t.Fatalf("SAA UNREGISTERED_USER = %d", code(a))
	}
	registered("after UNREGISTERED_USER")
}
