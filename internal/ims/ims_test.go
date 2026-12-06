package ims

import (
	"strings"
	"testing"

	"lodestarnetworks.co.uk/hyperion/internal/model"
)

const vcTemplate = `<!--VectorCore iFC Template. Variables: {imsi} {msisdn} {mnc} {mcc}-->
<PublicIdentity><Identity>sip:+{msisdn}@ims.mnc{mnc}.mcc{mcc}.3gppnetwork.org</Identity>
 <Extension><IdentityType>0</IdentityType><Extension><AliasIdentityGroupID>1</AliasIdentityGroupID></Extension></Extension></PublicIdentity>
<PublicIdentity><Identity>tel:+{msisdn}</Identity></PublicIdentity>
<PublicIdentity><BarringIndication>1</BarringIndication><Identity>sip:{imsi}@ims.mnc{mnc}.mcc{mcc}.3gppnetwork.org</Identity></PublicIdentity>
<InitialFilterCriteria><Priority>10</Priority><TriggerPoint><ConditionTypeCNF>0</ConditionTypeCNF>
 <SPT><ConditionNegated>0</ConditionNegated><Group>0</Group><Method>INVITE</Method></SPT></TriggerPoint>
 <ApplicationServer><ServerName>sip:tas.ims.mnc{mnc}.mcc{mcc}.3gppnetwork.org</ServerName><DefaultHandling>0</DefaultHandling></ApplicationServer>
 <ProfilePartIndicator>0</ProfilePartIndicator></InitialFilterCriteria>`

func TestVectorCoreTemplate(t *testing.T) {
	sub := &model.Subscriber{IMSI: "999700000000017", MSISDN: "447700900017",
		IMS: model.IMSProfile{Enabled: true, IMPI: "999700000000017@ims.mnc070.mcc999.3gppnetwork.org", ServiceProfileID: "lodestar"}}
	impus, err := TemplateIdentities(vcTemplate, sub)
	if err != nil {
		t.Fatal(err)
	}
	if len(impus) != 3 || impus[0].URI != "sip:+447700900017@ims.mnc070.mcc999.3gppnetwork.org" || impus[1].URI != "tel:+447700900017" || !impus[2].Barred {
		t.Fatalf("identities = %+v", impus)
	}
	sub.IMS.IMPUs = impus
	load := func(id string) *model.IMSServiceProfile {
		return &model.IMSServiceProfile{ID: id, XMLTemplate: vcTemplate}
	}
	x := Subscription(sub, impus, load)
	if !strings.Contains(x, "<PrivateID>999700000000017@ims.mnc070.mcc999.3gppnetwork.org</PrivateID>") ||
		!strings.Contains(x, "<ServerName>sip:tas.ims.mnc070.mcc999.3gppnetwork.org</ServerName>") ||
		strings.Count(x, "<ServiceProfile>") != 1 || strings.Contains(x, "{") {
		t.Fatalf("rendered subscription:\n%s", x)
	}
	if err := WellFormed(x[strings.Index(x, "<IMSSubscription"):]); err != nil {
		t.Fatalf("subscription is not well-formed: %v", err)
	}
	if HasUnregisteredServices(sub, impus[0].URI, load) {
		t.Fatal("a REGISTERED-only template reported unregistered services")
	}
	// A broken template falls back to the structured profile.
	broken := func(id string) *model.IMSServiceProfile {
		return &model.IMSServiceProfile{ID: id, XMLTemplate: "<PublicIdentity><Identity>x</PublicIdentity>"}
	}
	if x := Subscription(sub, impus, broken); !strings.Contains(x, "<Identity>tel:+447700900017</Identity>") {
		t.Fatalf("fallback rendering:\n%s", x)
	}
	// Without a 3GPP IMS domain, MCC and a padded MNC come from the IMSI.
	v := TemplateVars(&model.Subscriber{IMSI: "999700000000001"})
	if v["{mcc}"] != "999" || v["{mnc}"] != "070" {
		t.Fatalf("vars = %v", v)
	}
}

// Identities provisioned without the '+' (the VectorCore template
// spelling) are found, with their implicit set, by the '+' spelling; an
// identity provisioned in both spellings is found by the exact one.
func TestNumberSpellingLookups(t *testing.T) {
	const dom = "ims.mnc070.mcc999.3gppnetwork.org"
	sub := &model.Subscriber{IMSI: "999700000000001", MSISDN: "447700900001", IMS: model.IMSProfile{IMPUs: []model.IMPU{
		{URI: "sip:999700000000001@" + dom, ImplicitSet: 1, Barred: true},
		{URI: "sip:447700900001@" + dom, ImplicitSet: 1},
		{URI: "tel:447700900001", ImplicitSet: 1},
		{URI: "sip:447700900002@" + dom, ImplicitSet: 2},
		{URI: "sip:+447700900002@" + dom, ImplicitSet: 3},
	}}}
	if u := FindIMPU(sub, "tel:+447700900001"); u == nil || u.URI != "tel:447700900001" {
		t.Fatalf("FindIMPU(tel:+...) = %+v", u)
	}
	if set := ImplicitSet(sub, "sip:+447700900001@"+dom); len(set) != 3 || set[2].URI != "tel:447700900001" {
		t.Fatalf("ImplicitSet(sip:+...) = %+v", set)
	}
	for impu, want := range map[string]int{"sip:447700900002@" + dom: 2, "sip:+447700900002@" + dom: 3} {
		if u := FindIMPU(sub, impu); u == nil || u.ImplicitSet != want {
			t.Fatalf("FindIMPU(%s) = %+v, want set %d", impu, u, want)
		}
		if set := ImplicitSet(sub, impu); len(set) != 1 || set[0].ImplicitSet != want {
			t.Fatalf("ImplicitSet(%s) = %+v", impu, set)
		}
	}
	if FindIMPU(sub, "sip:+447700900001@other.example") != nil || ImplicitSet(sub, "tel:+447700900003") != nil || !HasIMPU(sub, "tel:+447700900001") {
		t.Fatal("matched the wrong identity")
	}
}
