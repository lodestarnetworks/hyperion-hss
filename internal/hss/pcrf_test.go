package hss

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/config"
	d "lodestarnetworks.co.uk/hyperion/internal/diameter"
	"lodestarnetworks.co.uk/hyperion/internal/model"
	"lodestarnetworks.co.uk/hyperion/internal/store"
)

func sessSend(t *testing.T, e *element, app, cmd uint32, sid string, avps ...*d.AVP) *d.Message {
	t.Helper()
	m := d.NewRequest(cmd, app)
	h, r := e.node.Identity()
	m.Add(d.SessionID.Str(sid), d.AuthApplicationID.U32(app), d.OriginHost.Str(h), d.OriginRealm.Str(r), d.DestinationRealm.Str("cnf.test"))
	m.Add(avps...)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ans, err := e.node.Send(ctx, m)
	if err != nil {
		t.Fatalf("send %s: %v", d.CommandAbbrev(app, cmd, true), err)
	}
	return ans
}

func ccr(reqType, num uint32, imsi, apn, ip string) []*d.AVP {
	avps := []*d.AVP{d.CCRequestType.U32(reqType), d.CCRequestNumber.U32(num)}
	if reqType == 1 {
		avps = append(avps, d.SubscriptionID.Group(d.SubscriptionIDType.U32(1), d.SubscriptionIDData.Str(imsi)),
			d.CalledStationID.Str(apn), d.FramedIPAddress.Raw(net.ParseIP(ip).To4()), d.RATType.U32(1004))
	}
	return avps
}

func audioMCD(num uint32, ue, remote string) *d.AVP {
	return d.MediaComponentDescription.Group(d.MediaComponentNumber.U32(num), d.MediaType.U32(0),
		d.MaxRequestedBandwidthUL.U32(64000), d.MaxRequestedBandwidthDL.U32(64000), d.FlowStatus.U32(2),
		d.MediaSubComponent.Group(d.FlowNumber.U32(1),
			d.FlowDescription.Str("permit out 17 from "+remote+" 50000 to "+ue+" 40000"),
			d.FlowDescription.Str("permit in 17 from "+ue+" 40000 to "+remote+" 50000")))
}

func expectReq(t *testing.T, e *element, cmd uint32) *d.Message {
	t.Helper()
	select {
	case m := <-e.in:
		if m.Code != cmd {
			t.Fatalf("got command %d, want %d", m.Code, cmd)
		}
		return m
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for command %d", cmd)
	}
	return nil
}

func TestPCRFVoLTEDedicatedBearers(t *testing.T) {
	s := startHSSWith(t, func(c *config.Config) { c.PCRF.Enabled = true })
	ctx := context.Background()
	gx := d.AppSpec{ID: d.AppGx, Vendor: d.Vendor3GPP}
	rx := d.AppSpec{ID: d.AppRx, Vendor: d.Vendor3GPP}
	pgw := newElement(t, s, "pgw01.epc.mnc070.mcc999.3gppnetwork.org", lodestarRealm, map[d.AppSpec][]uint32{gx: {d.CmdReAuth}})
	pcscf := newElement(t, s, "pcscf01.ims.mnc070.mcc999.3gppnetwork.org", "ims.mnc070.mcc999.3gppnetwork.org",
		map[d.AppSpec][]uint32{rx: {d.CmdReAuth, d.CmdAbortSession}})
	const imsi, ue, remote = "999700000000001", "10.45.0.7", "10.10.10.10"

	// Unknown subscribers and unsubscribed APNs are refused.
	if a := sessSend(t, pgw, d.AppGx, d.CmdCreditControl, "pgw01;bad;1", ccr(1, 0, "999709999999999", "ims", "10.45.0.9")...); result(a) != d.ResultUserUnknown {
		t.Fatalf("unknown IMSI result = %d", result(a))
	}
	if a := sessSend(t, pgw, d.AppGx, d.CmdCreditControl, "pgw01;bad;2", ccr(1, 0, imsi, "nope", "10.45.0.9")...); result(a) != d.ExpErrorInitialParameters {
		t.Fatalf("unsubscribed APN result = %d", result(a))
	}

	// CCR-I: default bearer QoS and APN-AMBR come from the APN profile.
	const gxSID = "pgw01;1;1"
	cca := sessSend(t, pgw, d.AppGx, d.CmdCreditControl, gxSID, ccr(1, 0, imsi, "ims", ue)...)
	if result(cca) != d.ResultSuccess {
		t.Fatalf("CCA-I result = %d", result(cca))
	}
	apn, _ := store.Get[model.APNProfile](ctx, s.Core.Store, "lodestar-ims")
	if q := cca.Path(d.DefaultEPSBearerQoS, d.QoSClassIdentifier).Uint32(); q != apn.QCI {
		t.Fatalf("default bearer QCI = %d, want %d", q, apn.QCI)
	}
	if v := cca.Path(d.QoSInformation, d.APNAggregateMaxBitrateDL).Uint32(); uint64(v) != apn.AMBRDL {
		t.Fatalf("APN-AMBR DL = %d", v)
	}

	// Rx AAR for a voice call: the PGW receives a RAR installing a QCI 1 GBR rule.
	const rxSID = "pcscf01;call;1"
	aaa := sessSend(t, pcscf, d.AppRx, d.CmdAA, rxSID, d.FramedIPAddress.Raw(net.ParseIP(ue).To4()),
		d.AFChargingIdentifier.Raw([]byte("icid-1")), audioMCD(1, ue, remote))
	if result(aaa) != d.ResultSuccess {
		t.Fatalf("AAA result = %d", result(aaa))
	}
	rar := expectReq(t, pgw, d.CmdReAuth)
	if rar.SessionIDValue() != gxSID {
		t.Fatalf("RAR session = %s", rar.SessionIDValue())
	}
	def := rar.Path(d.ChargingRuleInstall, d.ChargingRuleDefinition)
	if def == nil {
		t.Fatal("no Charging-Rule-Definition in RAR")
	}
	rule := def.Child(d.ChargingRuleName).String()
	qos := def.Child(d.QoSInformation)
	if q := qos.Child(d.QoSClassIdentifier).Uint32(); q != 1 {
		t.Fatalf("voice QCI = %d", q)
	}
	if g := qos.Child(d.GuaranteedBitrateUL).Uint32(); g != 64000 {
		t.Fatalf("GBR UL = %d", g)
	}
	dirs := map[uint32]string{}
	for _, fi := range def.ChildrenOf(d.FlowInformation) {
		dirs[fi.Child(d.FlowDirection).Uint32()] = fi.Child(d.FlowDescription).String()
	}
	if dirs[1] != "permit out 17 from 10.10.10.10 50000 to 10.45.0.7 40000" ||
		dirs[2] != "permit out 17 from 10.10.10.10 50000 to 10.45.0.7 40000" {
		t.Fatalf("flows = %v", dirs)
	}
	if string(def.Child(d.AFChargingIdentifier).Bytes()) != "icid-1" {
		t.Fatal("AF-Charging-Identifier not carried to the PCEF")
	}
	sess, err := store.Get[model.PolicySession](ctx, s.Core.Store, gxSID)
	if err != nil || len(sess.RxSessions) != 1 || len(sess.Rules) != 1 {
		t.Fatalf("Gx session = %+v, %v", sess, err)
	}

	// The PCEF reports the rule inactive: the P-CSCF hears about the lost bearer.
	cca = sessSend(t, pgw, d.AppGx, d.CmdCreditControl, gxSID, append(ccr(2, 1, "", "", ""),
		d.ChargingRuleReport.Group(d.ChargingRuleName.Str(rule), d.PCCRuleStatus.U32(1), d.RuleFailureCode.U32(4)))...)
	if result(cca) != d.ResultSuccess {
		t.Fatalf("CCA-U result = %d", result(cca))
	}
	if sa := expectReq(t, pcscf, d.CmdReAuth).U32(d.SpecificAction); sa != 2 {
		t.Fatalf("Specific-Action = %d, want INDICATION_OF_LOSS_OF_BEARER", sa)
	}

	// STR removes the dedicated bearer.
	if sta := sessSend(t, pcscf, d.AppRx, d.CmdSessionTermination, rxSID, d.TerminationCause.U32(1)); result(sta) != d.ResultSuccess {
		t.Fatalf("STA result = %d", result(sta))
	}
	if n := expectReq(t, pgw, d.CmdReAuth).Path(d.ChargingRuleRemove, d.ChargingRuleName).String(); n != rule {
		t.Fatalf("removed rule = %q", n)
	}

	// A new call, then the PDN connection ends: the P-CSCF gets ASR.
	if a := sessSend(t, pcscf, d.AppRx, d.CmdAA, "pcscf01;call;2", d.FramedIPAddress.Raw(net.ParseIP(ue).To4()), audioMCD(1, ue, remote)); result(a) != d.ResultSuccess {
		t.Fatalf("second AAA = %d", result(a))
	}
	expectReq(t, pgw, d.CmdReAuth)
	if a := sessSend(t, pgw, d.AppGx, d.CmdCreditControl, gxSID, ccr(3, 2, "", "", "")...); result(a) != d.ResultSuccess {
		t.Fatalf("CCA-T = %d", result(a))
	}
	if ac := expectReq(t, pcscf, d.CmdAbortSession).U32(d.AbortCause); ac != 0 {
		t.Fatalf("Abort-Cause = %d, want BEARER_RELEASED", ac)
	}
	if _, err := store.Get[model.PolicySession](ctx, s.Core.Store, gxSID); err == nil {
		t.Fatal("Gx session survived CCR-T")
	}

	// Without an IP-CAN session the AAR is refused.
	if a := sessSend(t, pcscf, d.AppRx, d.CmdAA, "pcscf01;call;3", d.FramedIPAddress.Raw(net.ParseIP(ue).To4()), audioMCD(1, ue, remote)); result(a) != d.ExpIPCANSessionNotAvailable {
		t.Fatalf("AAR without session = %d", result(a))
	}

	// A reused UE address replaces the stale Gx session.
	sessSend(t, pgw, d.AppGx, d.CmdCreditControl, "pgw01;2;1", ccr(1, 0, imsi, "ims", "10.45.0.8")...)
	sessSend(t, pgw, d.AppGx, d.CmdCreditControl, "pgw01;2;2", ccr(1, 0, "999700000000003", "ims", "10.45.0.8")...)
	if _, err := store.Get[model.PolicySession](ctx, s.Core.Store, "pgw01;2;1"); err == nil {
		t.Fatal("stale session for a reused UE address was kept")
	}
	if _, id, err := s.Core.Store.Owner(ctx, "ue_ipv4", "10.45.0.8"); err != nil || id != "pgw01;2;2" {
		t.Fatalf("UE address owner = %s %v", id, err)
	}
	if !strings.HasPrefix(rule, "rx-") {
		t.Fatalf("rule name = %s", rule)
	}

	// An emergency PDN connection from an unknown, SIM-less UE is accepted
	// with QCI 5 and ARP 1, and a P-CSCF can bind an emergency call to it.
	ecca := sessSend(t, pgw, d.AppGx, d.CmdCreditControl, "pgw01;sos;1", d.CCRequestType.U32(1), d.CCRequestNumber.U32(0),
		d.CalledStationID.Str("sos"), d.FramedIPAddress.Raw(net.ParseIP("10.46.0.2").To4()),
		d.UserEquipmentInfo.Group(d.UserEquipmentInfoType.U32(0), d.UserEquipmentInfoValue.Raw([]byte("0010100400000201"))))
	if result(ecca) != d.ResultSuccess || ecca.Path(d.DefaultEPSBearerQoS, d.QoSClassIdentifier).Uint32() != 5 ||
		ecca.Path(d.DefaultEPSBearerQoS, d.AllocationRetentionPrio, d.PriorityLevel).Uint32() != 1 {
		t.Fatalf("emergency CCA = %d", result(ecca))
	}
	if a := sessSend(t, pcscf, d.AppRx, d.CmdAA, "pcscf01;sos;1", d.FramedIPAddress.Raw(net.ParseIP("10.46.0.2").To4()), audioMCD(1, "10.46.0.2", remote)); result(a) != d.ResultSuccess {
		t.Fatalf("emergency AAR = %d", result(a))
	}
	expectReq(t, pgw, d.CmdReAuth)
}
