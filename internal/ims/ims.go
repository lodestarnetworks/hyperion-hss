// Package ims builds the TS 29.228 Annex D IMS subscription XML and shared
// IMS identity helpers.
package ims

import (
	"encoding/xml"
	"errors"
	"io"
	"regexp"
	"sort"
	"strings"

	"lodestarnetworks.co.uk/hyperion/internal/model"
)

type xIMSSubscription struct {
	XMLName        xml.Name          `xml:"IMSSubscription"`
	XSI            string            `xml:"xmlns:xsi,attr"`
	Schema         string            `xml:"xsi:noNamespaceSchemaLocation,attr"`
	PrivateID      string            `xml:"PrivateID"`
	ServiceProfile []xServiceProfile `xml:"ServiceProfile"`
}

type xServiceProfile struct {
	Raw            string            `xml:",innerxml"` // a rendered operator template
	PublicIdentity []xPublicIdentity `xml:"PublicIdentity"`
	CNAuth         *xCNAuth          `xml:"CoreNetworkServicesAuthorization,omitempty"`
	IFC            []xIFC            `xml:"InitialFilterCriteria"`
	Extension      *xSPExtension     `xml:"Extension,omitempty"`
}

type xCNAuth struct {
	SubscribedMediaProfileID int `xml:"SubscribedMediaProfileId"`
}

type xSPExtension struct {
	SharedIFCSetID []int `xml:"SharedIFCSetID"`
}

type xPublicIdentity struct {
	BarringIndication *int          `xml:"BarringIndication,omitempty"`
	Identity          string        `xml:"Identity"`
	Extension         *xPIExtension `xml:"Extension,omitempty"`
}

type xPIExtension struct {
	IdentityType int            `xml:"IdentityType"`
	Extension    *xPIExtension2 `xml:"Extension,omitempty"`
}

type xPIExtension2 struct {
	DisplayName string         `xml:"DisplayName,omitempty"`
	Extension   *xPIExtension3 `xml:"Extension,omitempty"`
}

type xPIExtension3 struct {
	WildcardedIMPU string `xml:"Extension>WildcardedIMPU,omitempty"`
}

type xIFC struct {
	Priority             int       `xml:"Priority"`
	TriggerPoint         *xTrigger `xml:"TriggerPoint,omitempty"`
	ApplicationServer    xAS       `xml:"ApplicationServer"`
	ProfilePartIndicator *int      `xml:"ProfilePartIndicator,omitempty"`
}

type xTrigger struct {
	ConditionTypeCNF int    `xml:"ConditionTypeCNF"`
	SPT              []xSPT `xml:"SPT"`
}

type xSPT struct {
	ConditionNegated   int      `xml:"ConditionNegated"`
	Group              []int    `xml:"Group"`
	RequestURI         string   `xml:"RequestURI,omitempty"`
	Method             string   `xml:"Method,omitempty"`
	SIPHeader          *xHeader `xml:"SIPHeader,omitempty"`
	SessionCase        *int     `xml:"SessionCase,omitempty"`
	SessionDescription *xSDP    `xml:"SessionDescription,omitempty"`
	Extension          *xSPTExt `xml:"Extension,omitempty"`
}

type xHeader struct {
	Header  string `xml:"Header"`
	Content string `xml:"Content,omitempty"`
}

type xSDP struct {
	Line    string `xml:"Line"`
	Content string `xml:"Content,omitempty"`
}

type xSPTExt struct {
	RegistrationType []int `xml:"RegistrationType"`
}

type xAS struct {
	ServerName      string  `xml:"ServerName"`
	DefaultHandling int     `xml:"DefaultHandling"`
	ServiceInfo     string  `xml:"ServiceInfo,omitempty"`
	Extension       *xASExt `xml:"Extension,omitempty"`
}

type xASExt struct {
	IncludeRegisterRequest  *struct{} `xml:"IncludeRegisterRequest,omitempty"`
	IncludeRegisterResponse *struct{} `xml:"IncludeRegisterResponse,omitempty"`
}

// ImplicitSet returns the IMPUs registered together with impu (same
// implicit registration set number), impu matched as FindIMPU does.
func ImplicitSet(sub *model.Subscriber, impu string) []model.IMPU {
	u := FindIMPU(sub, impu)
	if u == nil {
		return nil
	}
	set := u.ImplicitSet
	var out []model.IMPU
	for _, x := range sub.IMS.IMPUs {
		if x.ImplicitSet == set {
			out = append(out, x)
		}
	}
	return out
}

// HasIMPU reports whether the subscriber owns impu.
func HasIMPU(sub *model.Subscriber, impu string) bool {
	for _, u := range sub.IMS.IMPUs {
		if model.SameIMPU(u.URI, impu) {
			return true
		}
	}
	if strings.HasPrefix(strings.ToLower(impu), "tel:") && sub.MSISDN != "" {
		return strings.TrimPrefix(strings.SplitN(impu[4:], ";", 2)[0], "+") == sub.MSISDN
	}
	return false
}

// FindIMPU returns the subscriber's IMPU entry for impu: the entry spelt
// that way, or else the one with the same number spelt with or without the
// '+'.
func FindIMPU(sub *model.Subscriber, impu string) *model.IMPU {
	n := model.NormalizeIMPU(impu)
	var alt *model.IMPU
	for i := range sub.IMS.IMPUs {
		u := &sub.IMS.IMPUs[i]
		if model.NormalizeIMPU(u.URI) == n {
			return u
		}
		if alt == nil && model.SameIMPU(u.URI, impu) {
			alt = u
		}
	}
	return alt
}

// ProfileLoader resolves IMS service profiles by id.
type ProfileLoader func(id string) *model.IMSServiceProfile

// Subscription renders the IMSSubscription XML for the given IMPUs, grouped
// into ServiceProfile elements by their effective service profile.
func Subscription(sub *model.Subscriber, impus []model.IMPU, load ProfileLoader) string {
	groups := map[string][]model.IMPU{}
	var order []string
	for _, u := range impus {
		id := u.ServiceProfileID
		if id == "" {
			id = sub.IMS.ServiceProfileID
		}
		if _, ok := groups[id]; !ok {
			order = append(order, id)
		}
		groups[id] = append(groups[id], u)
	}
	doc := xIMSSubscription{XSI: "http://www.w3.org/2001/XMLSchema-instance", Schema: "CxDataType.xsd", PrivateID: sub.IMS.IMPI}
	for _, id := range order {
		if p := load(id); p != nil && p.XMLTemplate != "" {
			if raw, err := RenderTemplate(p.XMLTemplate, sub); err == nil {
				doc.ServiceProfile = append(doc.ServiceProfile, xServiceProfile{Raw: raw})
				continue
			}
		}
		var sp xServiceProfile
		for _, u := range groups[id] {
			pi := xPublicIdentity{Identity: u.URI}
			if u.Barred {
				one := 1
				pi.BarringIndication = &one
			}
			ext := &xPIExtension{IdentityType: 0}
			if u.Wildcard != "" {
				ext.IdentityType = 3
				ext.Extension = &xPIExtension2{Extension: &xPIExtension3{WildcardedIMPU: u.Wildcard}}
			}
			if u.DisplayName != "" {
				if ext.Extension == nil {
					ext.Extension = &xPIExtension2{}
				}
				ext.Extension.DisplayName = u.DisplayName
			}
			pi.Extension = ext
			sp.PublicIdentity = append(sp.PublicIdentity, pi)
		}
		if p := load(id); p != nil {
			if p.SubscribedMediaProfileID != nil {
				sp.CNAuth = &xCNAuth{SubscribedMediaProfileID: *p.SubscribedMediaProfileID}
			}
			ifcs := append([]model.IFC(nil), p.IFCs...)
			sort.SliceStable(ifcs, func(i, j int) bool { return ifcs[i].Priority < ifcs[j].Priority })
			for _, f := range ifcs {
				sp.IFC = append(sp.IFC, renderIFC(f))
			}
			if len(p.SharedIFCSets) > 0 {
				sp.Extension = &xSPExtension{SharedIFCSetID: p.SharedIFCSets}
			}
		}
		doc.ServiceProfile = append(doc.ServiceProfile, sp)
	}
	b, _ := xml.Marshal(doc)
	return xml.Header + string(b)
}

func renderIFC(f model.IFC) xIFC {
	x := xIFC{Priority: f.Priority, ProfilePartIndicator: f.ProfilePartIndicator,
		ApplicationServer: xAS{ServerName: f.ServerName, DefaultHandling: f.DefaultHandling, ServiceInfo: f.ServiceInfo}}
	if f.IncludeRegisterRequest || f.IncludeRegisterResponse {
		e := &xASExt{}
		if f.IncludeRegisterRequest {
			e.IncludeRegisterRequest = &struct{}{}
		}
		if f.IncludeRegisterResponse {
			e.IncludeRegisterResponse = &struct{}{}
		}
		x.ApplicationServer.Extension = e
	}
	if len(f.SPTs) > 0 {
		t := &xTrigger{}
		if f.ConditionTypeCNF {
			t.ConditionTypeCNF = 1
		}
		for _, s := range f.SPTs {
			xs := xSPT{Group: []int{s.Group}, RequestURI: s.RequestURI, Method: s.Method, SessionCase: s.SessionCase}
			if s.Negated {
				xs.ConditionNegated = 1
			}
			if s.Header != "" {
				xs.SIPHeader = &xHeader{Header: s.Header, Content: s.HeaderContent}
			}
			if s.SDPLine != "" {
				xs.SessionDescription = &xSDP{Line: s.SDPLine, Content: s.SDPContent}
			}
			if len(s.RegistrationTypes) > 0 {
				xs.Extension = &xSPTExt{RegistrationType: s.RegistrationTypes}
			}
			t.SPT = append(t.SPT, xs)
		}
		x.TriggerPoint = t
	}
	return x
}

// HasUnregisteredServices reports whether any iFC applies in the
// unregistered state (no profile part indicator or indicator = 1).
func HasUnregisteredServices(sub *model.Subscriber, impu string, load ProfileLoader) bool {
	id := sub.IMS.ServiceProfileID
	if u := FindIMPU(sub, impu); u != nil && u.ServiceProfileID != "" {
		id = u.ServiceProfileID
	}
	p := load(id)
	if p == nil {
		return false
	}
	if p.XMLTemplate != "" {
		// Profile part 0 is REGISTERED only; anything else serves unregistered users.
		t := strings.ReplaceAll(p.XMLTemplate, " ", "")
		return strings.Contains(t, "<InitialFilterCriteria>") &&
			strings.Count(t, "<InitialFilterCriteria>") > strings.Count(t, "<ProfilePartIndicator>0</ProfilePartIndicator>")
	}
	for _, f := range p.IFCs {
		if f.ProfilePartIndicator == nil || *f.ProfilePartIndicator == 1 {
			return true
		}
	}
	return false
}

var reIMSDomain = regexp.MustCompile(`mnc([0-9]{3})\.mcc([0-9]{3})`)

// TemplateVars returns the {imsi} {msisdn} {mcc} {mnc} substitutions for a
// subscriber. MCC and the three-digit MNC come from the IMS domain of the
// private identity (ims.mncXXX.mccYYY.3gppnetwork.org), else from the IMSI.
func TemplateVars(sub *model.Subscriber) map[string]string {
	mcc, mnc := "", ""
	if m := reIMSDomain.FindStringSubmatch(sub.IMS.IMPI); m != nil {
		mnc, mcc = m[1], m[2]
	} else if len(sub.IMSI) >= 5 {
		mcc, mnc = sub.IMSI[:3], "0"+sub.IMSI[3:5]
	}
	return map[string]string{"{imsi}": sub.IMSI, "{msisdn}": sub.MSISDN, "{mcc}": mcc, "{mnc}": mnc}
}

// RenderTemplate expands a ServiceProfile template and checks that the
// result is well-formed XML.
func RenderTemplate(tpl string, sub *model.Subscriber) (string, error) {
	vars := TemplateVars(sub)
	var pairs []string
	for k, v := range vars {
		pairs = append(pairs, k, xmlEscape(v))
	}
	out := strings.NewReplacer(pairs...).Replace(tpl)
	if err := WellFormed("<ServiceProfile>" + out + "</ServiceProfile>"); err != nil {
		return "", err
	}
	return out, nil
}

func xmlEscape(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// WellFormed reports whether s parses as one XML element.
func WellFormed(s string) error {
	dec := xml.NewDecoder(strings.NewReader(s))
	depth, roots := 0, 0
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			if depth != 0 || roots != 1 {
				return errors.New("ims: template is not a single well-formed element")
			}
			return nil
		}
		if err != nil {
			return err
		}
		switch tok.(type) {
		case xml.StartElement:
			if depth == 0 {
				roots++
			}
			depth++
		case xml.EndElement:
			depth--
		}
	}
}

// TemplateIdentities lists the PublicIdentity entries a rendered template
// declares, so the HSS can index them for Cx and Sh lookups.
func TemplateIdentities(tpl string, sub *model.Subscriber) ([]model.IMPU, error) {
	raw, err := RenderTemplate(tpl, sub)
	if err != nil {
		return nil, err
	}
	var sp struct {
		PIs []struct {
			Identity string `xml:"Identity"`
			Barring  int    `xml:"BarringIndication"`
		} `xml:"PublicIdentity"`
	}
	if err := xml.Unmarshal([]byte("<ServiceProfile>"+raw+"</ServiceProfile>"), &sp); err != nil {
		return nil, err
	}
	var out []model.IMPU
	for _, pi := range sp.PIs {
		if pi.Identity != "" {
			out = append(out, model.IMPU{URI: strings.TrimSpace(pi.Identity), ImplicitSet: 1, Barred: pi.Barring == 1})
		}
	}
	return out, nil
}
