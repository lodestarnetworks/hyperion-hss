package model

// Numbers in IMS public identities. The 3GPP form of a number identity is
// E.164 with its '+' (tel:+447700900123, sip:+447700900123@domain); the
// PyHSS and VectorCore templates write it without (tel:447700900123,
// sip:447700900123@domain). These helpers match the two spellings, and
// rewrite the second into the first.

import "strings"

// numberIMPU splits a number identity, tel:[+]digits or sip:[+]digits@host:
// its scheme, digits, the text after the user part, and whether the '+'
// was there.
func numberIMPU(uri string) (scheme, digits, rest string, plus, ok bool) {
	u := strings.TrimSpace(uri)
	l := strings.ToLower(u)
	var body string
	switch {
	case strings.HasPrefix(l, "tel:"):
		scheme, body = "tel", u[4:]
	case strings.HasPrefix(l, "sip:"):
		scheme, body = "sip", u[4:]
	case strings.HasPrefix(l, "sips:"):
		scheme, body = "sips", u[5:]
	default:
		return
	}
	user := body
	if scheme == "tel" {
		if i := strings.IndexByte(body, ';'); i >= 0 {
			user, rest = body[:i], body[i:]
		}
		if strings.Contains(strings.ToLower(rest), "phone-context=") {
			return // a local number
		}
	} else {
		at := strings.IndexByte(body, '@')
		if at < 0 {
			return
		}
		user, rest = body[:at], body[at:]
		if strings.ContainsAny(user, ";:") {
			return // user parameters or a password
		}
	}
	if strings.HasPrefix(user, "+") {
		plus, user = true, user[1:]
	}
	if len(user) < 7 || len(user) > 15 || !allDigits(user) {
		return
	}
	return scheme, user, rest, plus, true
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

// PlusIMPU writes an identity of one of msisdns with the '+'
// (tel:447700900123 → tel:+447700900123, sip:447700900123@d →
// sip:+447700900123@d). Other identities come back unchanged.
func PlusIMPU(uri string, msisdns ...string) string {
	scheme, digits, rest, plus, ok := numberIMPU(uri)
	if !ok || plus {
		return uri
	}
	for _, m := range msisdns {
		if m = strings.TrimPrefix(m, "+"); m != "" && m == digits {
			return scheme + ":+" + digits + rest
		}
	}
	return uri
}

// AlternateIMPU is the other spelling of a number identity: with the '+'
// when it has none, without when it has; "" for other identities.
func AlternateIMPU(uri string) string {
	scheme, digits, rest, plus, ok := numberIMPU(uri)
	if !ok {
		return ""
	}
	if plus {
		return scheme + ":" + digits + rest
	}
	return scheme + ":+" + digits + rest
}

// SameIMPU reports whether two identities are one, numbers spelt with or
// without the '+'.
func SameIMPU(a, b string) bool {
	if NormalizeIMPU(a) == NormalizeIMPU(b) {
		return true
	}
	s1, d1, r1, _, ok1 := numberIMPU(a)
	s2, d2, r2, _, ok2 := numberIMPU(b)
	if !ok1 || !ok2 || d1 != d2 || (s1 == "tel") != (s2 == "tel") {
		return false
	}
	return s1 == "tel" || strings.EqualFold(hostOf(r1), hostOf(r2))
}

func hostOf(rest string) string {
	rest = strings.TrimPrefix(rest, "@")
	if i := strings.IndexAny(rest, ";:?>"); i >= 0 {
		rest = rest[:i]
	}
	return rest
}

// Registration is impu's registration state ("registered", "unregistered"
// or ""). Registrations are kept under the subscriber's own spelling of
// each identity, and the request may spell a number the other way
// (tel:+447700900123 for tel:447700900123), so that spelling counts too;
// the exact one wins.
func (s *IMSState) Registration(impu string) string {
	if s == nil {
		return ""
	}
	if v, ok := s.Registrations[NormalizeIMPU(impu)]; ok {
		return v
	}
	state := ""
	for k, v := range s.Registrations {
		if SameIMPU(k, impu) && (state == "" || v == "registered") {
			state = v
		}
	}
	return state
}
