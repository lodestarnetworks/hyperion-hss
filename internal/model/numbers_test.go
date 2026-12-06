package model

import "testing"

func TestPlusIMPU(t *testing.T) {
	nums := []string{"447700900123", "+447700900999"}
	for in, want := range map[string]string{
		"tel:447700900123":                   "tel:+447700900123",
		"sip:447700900123@ims.example":       "sip:+447700900123@ims.example",
		"sip:447700900999@ims.example;x=y":   "sip:+447700900999@ims.example;x=y",
		"tel:+447700900123":                  "tel:+447700900123",               // already right
		"sip:447700900555@ims.example":       "sip:447700900555@ims.example",    // not this subscriber's number
		"sip:999700000000001@ims.example":    "sip:999700000000001@ims.example", // the IMSI identity
		"tel:447700900123;phone-context=x.y": "tel:447700900123;phone-context=x.y",
		"sip:alice@ims.example":              "sip:alice@ims.example",
	} {
		if got := PlusIMPU(in, nums...); got != want {
			t.Errorf("PlusIMPU(%s) = %s, want %s", in, got, want)
		}
	}
}

func TestSameIMPU(t *testing.T) {
	for _, c := range []struct {
		a, b string
		same bool
	}{
		{"tel:447700900123", "tel:+447700900123", true},
		{"sip:447700900123@IMS.example", "sip:+447700900123@ims.example", true},
		{"sip:447700900123@ims.example", "sip:+447700900123@other.example", false},
		{"sip:447700900123@ims.example", "tel:+447700900123", false},
		{"sip:447700900123@ims.example", "sip:447700900124@ims.example", false},
		{"SIP:alice@IMS.example", "sip:alice@ims.example", true},
	} {
		if got := SameIMPU(c.a, c.b); got != c.same {
			t.Errorf("SameIMPU(%s, %s) = %v", c.a, c.b, got)
		}
	}
	if AlternateIMPU("sip:+447700900123@d") != "sip:447700900123@d" || AlternateIMPU("tel:447700900123") != "tel:+447700900123" || AlternateIMPU("sip:bob@d") != "" {
		t.Error("AlternateIMPU")
	}
}

// Registrations are kept under the subscriber's own spelling; a request may
// spell the number the other way.
func TestIMSStateRegistration(t *testing.T) {
	st := &IMSState{Registrations: map[string]string{
		"sip:447700900123@ims.example": "registered", "tel:447700900123": "registered",
		"sip:999700000000001@ims.example": "registered", "sip:bob@ims.example": "unregistered",
	}}
	for impu, want := range map[string]string{
		"tel:+447700900123":                        "registered",
		"sip:+447700900123@IMS.example":            "registered",
		"sip:+447700900123@ims.example;user=phone": "registered",
		"sip:447700900123@ims.example":             "registered",
		"sip:+447700900123@other.example":          "",
		"tel:+447700900124":                        "",
		"sip:bob@ims.example":                      "unregistered",
	} {
		if got := st.Registration(impu); got != want {
			t.Errorf("Registration(%s) = %q, want %q", impu, got, want)
		}
	}
	// The exact spelling wins; otherwise a registered spelling does.
	st = &IMSState{Registrations: map[string]string{"tel:+447700900123": "unregistered", "tel:447700900123": "registered"}}
	if st.Registration("tel:+447700900123") != "unregistered" {
		t.Error("the exact spelling did not win")
	}
	st = &IMSState{Registrations: map[string]string{"sip:447700900123@d": "unregistered", "sip:+447700900123@d;x=1": "registered"}}
	if st.Registration("sip:+447700900123@d") != "registered" {
		t.Error("an alternate registered spelling lost")
	}
	if (*IMSState)(nil).Registration("tel:+447700900123") != "" {
		t.Error("nil state")
	}
}

func TestIMPUForNumberSpelling(t *testing.T) {
	sub := &Subscriber{IMS: IMSProfile{IMPUs: []IMPU{
		{URI: "sip:!.*!@ims.example", Wildcard: "sip:!.*!@ims.example", PSI: true},
		{URI: "sip:447700900123@ims.example", ImplicitSet: 1},
		{URI: "tel:447700900123", ImplicitSet: 1},
		{URI: "tel:+447700900999", ImplicitSet: 2},
		{URI: "tel:447700900999", ImplicitSet: 3},
	}}}
	for uri, want := range map[string]string{
		"sip:+447700900123@ims.example": "sip:447700900123@ims.example", // before the wildcard
		"tel:+447700900123":             "tel:447700900123",
		"tel:447700900999":              "tel:447700900999", // exact wins
		"tel:+447700900999":             "tel:+447700900999",
	} {
		if u, wc := sub.IMPUFor(uri); u == nil || wc || u.URI != want {
			t.Errorf("IMPUFor(%s) = %+v %v, want %s", uri, u, wc, want)
		}
	}
	if u, wc := sub.IMPUFor("sip:room1@ims.example"); u == nil || !wc {
		t.Errorf("wildcard: %+v %v", u, wc)
	}
}
