// Package model defines the HSS domain: federation members (tenants) with
// their PLMN identities, numbering and service permissions; subscribers and
// their EPS, IMS, SMS and non-3GPP profiles; roaming agreements; dynamic
// serving state; and operator accounts.
package model

import (
	"fmt"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion/internal/auth"
)

// Meta carries replication and audit metadata common to every document.
type Meta struct {
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	Version   int64     `json:"version"`
	Site      string    `json:"site,omitempty"`
}

// Doc is implemented by every persisted entity.
type Doc interface {
	DocKind() string
	DocID() string
	DocMember() string
	DocMeta() *Meta
	DocKeys() []Key
	DocStatus() string
	DocSearch() string
}

// Key is a globally unique secondary key owned by a document.
type Key struct {
	Kind  string
	Value string
}

// Document kinds.
const (
	KindMember         = "member"
	KindSubscriber     = "subscriber"
	KindSecret         = "secret"
	KindEPSState       = "eps_state"
	KindIMSState       = "ims_state"
	KindAPN            = "apn_profile"
	KindIMSProfile     = "ims_profile"
	KindRoaming        = "roaming"
	KindEquipment      = "equipment"
	KindShRepository   = "sh_repository"
	KindShSubscription = "sh_subscription"
	KindUser           = "user"
	KindAPIKey         = "api_key"
	KindSIM            = "sim"
	KindChargingRule   = "charging_rule"
	KindPolicySession  = "pcrf_session"
	KindRxSession      = "rx_session"
	KindUSSDRoute      = "ussd_route"
	KindWebhook        = "webhook"
	KindUsagePolicy    = "usage_policy"
	KindUsage          = "usage"
)

// PLMN is a mobile network identity.
type PLMN struct {
	MCC string `json:"mcc"`
	MNC string `json:"mnc"`
}

// String returns MCC+MNC digits, e.g. "99970".
func (p PLMN) String() string { return p.MCC + p.MNC }

// Bytes returns the 3-octet TBCD encoding.
func (p PLMN) Bytes() []byte {
	b, _ := auth.EncodePLMN(p.MCC, p.MNC)
	return b
}

// Validate checks digit counts.
func (p PLMN) Validate() error {
	_, err := auth.EncodePLMN(p.MCC, p.MNC)
	return err
}

// EPCRealm returns epc.mncXXX.mccYYY.3gppnetwork.org (TS 23.003 §19.2).
func (p PLMN) EPCRealm() string {
	return fmt.Sprintf("epc.mnc%s.mcc%s.3gppnetwork.org", padMNC(p.MNC), p.MCC)
}

// IMSDomain returns ims.mncXXX.mccYYY.3gppnetwork.org (TS 23.003 §13.2).
func (p PLMN) IMSDomain() string {
	return fmt.Sprintf("ims.mnc%s.mcc%s.3gppnetwork.org", padMNC(p.MNC), p.MCC)
}

// ServingNetworkName returns the 5G serving network name (TS 24.501 §9.12.1).
func (p PLMN) ServingNetworkName() string {
	return fmt.Sprintf("5G:mnc%s.mcc%s.3gppnetwork.org", padMNC(p.MNC), p.MCC)
}

func padMNC(mnc string) string {
	if len(mnc) == 2 {
		return "0" + mnc
	}
	return mnc
}

// ParsePLMN accepts "MCC-MNC", "MCC/MNC" or 5/6 digits (2-digit MNC assumed
// for 5 digits).
func ParsePLMN(s string) (PLMN, error) {
	s = strings.NewReplacer("-", "", "/", "", " ", "").Replace(s)
	if len(s) != 5 && len(s) != 6 {
		return PLMN{}, fmt.Errorf("invalid PLMN %q", s)
	}
	p := PLMN{MCC: s[:3], MNC: s[3:]}
	return p, p.Validate()
}

// RoamingRule allows or bars roaming in one network (or, with MNC "*", a
// whole country), like VectorCore and PyHSS roaming_rules. The first
// enabled rule matching the visited PLMN decides: a deny rule bars the
// network outright; an allow rule admits a network outside the federation
// (federation members always need a roaming agreement).
type RoamingRule struct {
	Name    string `json:"name,omitempty"`
	MCC     string `json:"mcc"`
	MNC     string `json:"mnc"`
	Allow   bool   `json:"allow"`
	Enabled bool   `json:"enabled"`
}

// Matches reports whether the rule covers a PLMN written as MCC followed by MNC.
func (r RoamingRule) Matches(plmn string) bool {
	if len(plmn) < 5 || plmn[:3] != r.MCC {
		return false
	}
	return r.MNC == "*" || r.MNC == plmn[3:]
}

// RoamingRuleFor returns the first enabled rule matching a visited PLMN.
func (m *Member) RoamingRuleFor(plmn string) *RoamingRule {
	for i := range m.RoamingRules {
		if r := &m.RoamingRules[i]; r.Enabled && r.Matches(plmn) {
			return r
		}
	}
	return nil
}

// Services are the capabilities a member is permitted to use.
type Services struct {
	EPS     bool `json:"eps"`
	Legacy  bool `json:"legacy_2g3g"`
	IMS     bool `json:"ims"`
	SMS     bool `json:"sms"`
	NonEPC  bool `json:"non_3gpp"`
	Roaming bool `json:"roaming"`
	LCS     bool `json:"lcs"`
	GBA     bool `json:"gba"`
	FiveG   bool `json:"5g"`
}

// NumberRange is a block of E.164 numbers allocated or sub-allocated to a member.
type NumberRange struct {
	Start   string `json:"start"`
	End     string `json:"end"`
	Service string `json:"service"` // mobile | fixed | ims
	Label   string `json:"label,omitempty"`
}

// Contains reports whether msisdn lies in the range.
func (r NumberRange) Contains(msisdn string) bool {
	return len(msisdn) == len(r.Start) && len(r.Start) == len(r.End) && msisdn >= r.Start && msisdn <= r.End
}

// Size returns the number of numbers in the range.
func (r NumberRange) Size() int64 {
	var a, b int64
	if _, err := fmt.Sscan(r.Start, &a); err != nil {
		return 0
	}
	if _, err := fmt.Sscan(r.End, &b); err != nil {
		return 0
	}
	if b < a {
		return 0
	}
	return b - a + 1
}

// IMSSettings are member-level IMS defaults used in Cx answers.
type IMSSettings struct {
	SCSCFNames            []string `json:"scscf_names,omitempty"`
	MandatoryCapabilities []uint32 `json:"mandatory_capabilities,omitempty"`
	OptionalCapabilities  []uint32 `json:"optional_capabilities,omitempty"`
	PrimaryCCF            string   `json:"primary_ccf,omitempty"`
	SecondaryCCF          string   `json:"secondary_ccf,omitempty"`
	PrimaryECF            string   `json:"primary_ecf,omitempty"`
	SecondaryECF          string   `json:"secondary_ecf,omitempty"`
}

// Member is a federation participant: an independent operator whose PLMN
// identity, numbering and subscribers are kept separate from every other
// member.
type Member struct {
	ID             string        `json:"id"`
	Name           string        `json:"name"`
	Status         string        `json:"status"` // active | onboarding | suspended
	PLMNs          []PLMN        `json:"plmns"`
	Realm          string        `json:"realm"`
	ExtraRealms    []string      `json:"extra_realms,omitempty"`
	IMSDomain      string        `json:"ims_domain"`
	Services       Services      `json:"services"`
	NumberRanges   []NumberRange `json:"number_ranges"`
	MaxSubscribers int           `json:"max_subscribers"`
	IMS            IMSSettings   `json:"ims"`
	Contact        string        `json:"contact,omitempty"`
	Notes          string        `json:"notes,omitempty"`
	RoamingRules   []RoamingRule `json:"roaming_rules,omitempty"`
	AutoProvision  AutoProvision `json:"auto_provision"`
	Meta
}

func (m *Member) DocKind() string   { return KindMember }
func (m *Member) DocID() string     { return m.ID }
func (m *Member) DocMember() string { return m.ID }
func (m *Member) DocMeta() *Meta    { return &m.Meta }
func (m *Member) DocStatus() string { return m.Status }
func (m *Member) DocSearch() string { return strings.ToLower(m.ID + " " + m.Name) }
func (m *Member) DocKeys() []Key {
	var k []Key
	for _, p := range m.PLMNs {
		k = append(k, Key{"plmn", p.String()})
	}
	if m.Realm != "" {
		k = append(k, Key{"realm", strings.ToLower(m.Realm)})
	}
	for _, r := range m.ExtraRealms {
		k = append(k, Key{"realm", strings.ToLower(r)})
	}
	if m.IMSDomain != "" {
		k = append(k, Key{"ims_domain", strings.ToLower(m.IMSDomain)})
	}
	return k
}

// HomePLMN returns the first PLMN.
func (m *Member) HomePLMN() PLMN {
	if len(m.PLMNs) == 0 {
		return PLMN{}
	}
	return m.PLMNs[0]
}

// OwnsIMSI reports whether the IMSI starts with one of the member's PLMNs.
// Two- and three-digit MNC ambiguity is resolved by the PLMN definition.
func (m *Member) OwnsIMSI(imsi string) bool {
	return m.PLMNForIMSI(imsi) != nil
}

// PLMNForIMSI returns the member PLMN that prefixes the IMSI.
func (m *Member) PLMNForIMSI(imsi string) *PLMN {
	for i := range m.PLMNs {
		if strings.HasPrefix(imsi, m.PLMNs[i].String()) {
			return &m.PLMNs[i]
		}
	}
	return nil
}

// OwnsPLMN reports whether p is one of the member's PLMNs.
func (m *Member) OwnsPLMN(p string) bool {
	for _, x := range m.PLMNs {
		if x.String() == p {
			return true
		}
	}
	return false
}

// NumberRangeFor returns the range containing msisdn.
func (m *Member) NumberRangeFor(msisdn string) *NumberRange {
	for i := range m.NumberRanges {
		if m.NumberRanges[i].Contains(msisdn) {
			return &m.NumberRanges[i]
		}
	}
	return nil
}

// Active reports whether the member may currently serve traffic.
func (m *Member) Active() bool {
	return m.Status == "" || m.Status == "active" || m.Status == "onboarding"
}

// AuthProfile holds the non-secret authentication configuration.
type AuthProfile struct {
	Algorithm string                  `json:"algorithm"` // milenage | tuak | xor
	AMF       string                  `json:"amf"`       // 4 hex digits
	OPType    string                  `json:"op_type"`   // opc | op
	Tuak      *auth.TuakParams        `json:"tuak,omitempty"`
	Milenage  *auth.MilenageConstants `json:"milenage_constants,omitempty"`
	KeySet    bool                    `json:"key_set"`
}

// Secrets is the confidential key material, sealed at rest.
type Secrets struct {
	IMSI           string `json:"imsi"`
	K              []byte `json:"k"`
	OP             []byte `json:"op"` // OPc, OP, TOPc or TOP according to AuthProfile
	DigestPassword string `json:"digest_password,omitempty"`
	// SIM holds card administration secrets (PIN, PUK, ADM, OTA keys,
	// eSIM activation codes) kept with the authentication keys.
	SIM map[string]string `json:"sim,omitempty"`
}

// EPSProfile is the EPS/LTE subscription (TS 29.272 Subscription-Data).
type EPSProfile struct {
	Enabled                 bool              `json:"enabled"`
	NetworkAccessMode       string            `json:"network_access_mode"` // packet_only | packet_and_circuit
	AMBRUL                  uint64            `json:"ambr_ul"`
	AMBRDL                  uint64            `json:"ambr_dl"`
	APNs                    []string          `json:"apns"`
	DefaultAPN              string            `json:"default_apn"`
	StaticIPs               map[string]string `json:"static_ips,omitempty"`
	AccessRestrictions      []string          `json:"access_restrictions,omitempty"`
	ChargingCharacteristics string            `json:"charging_characteristics,omitempty"`
	PeriodicTAUTimer        uint32            `json:"periodic_tau_timer,omitempty"`
	RFSP                    uint32            `json:"rfsp,omitempty"`
	UEUsageType             *uint32           `json:"ue_usage_type,omitempty"`
	STNSR                   string            `json:"stn_sr,omitempty"`
	ICSIndicator            *bool             `json:"ics_indicator,omitempty"`
	MPSPriority             bool              `json:"mps_priority,omitempty"`
	Interworking5GS         bool              `json:"interworking_5gs,omitempty"`
	RelayNode               bool              `json:"relay_node,omitempty"`
	CoreNetworkRestrictions uint32            `json:"core_network_restrictions,omitempty"`
}

// IMPU is an IMS public user identity.
type IMPU struct {
	URI              string `json:"uri"`
	Barred           bool   `json:"barred,omitempty"`
	ImplicitSet      int    `json:"implicit_set"`
	ServiceProfileID string `json:"service_profile_id,omitempty"`
	DisplayName      string `json:"display_name,omitempty"`
	Wildcard         string `json:"wildcard,omitempty"` // wildcarded IMPU or PSI: TS 23.003 "!regex!" form or a regex
	// PSI marks a public service identity hosted by an application server
	// (TS 23.228 §5.4.12); PSIInactive deactivates it (Sh PSI activation)
	// and ASName routes it straight to its AS.
	PSI         bool   `json:"psi,omitempty"`
	PSIInactive bool   `json:"psi_inactive,omitempty"`
	ASName      string `json:"as_name,omitempty"`
}

// IMSProfile is the IMS subscription.
type IMSProfile struct {
	Enabled          bool     `json:"enabled"`
	IMPI             string   `json:"impi,omitempty"`
	IMPUs            []IMPU   `json:"impus,omitempty"`
	ServiceProfileID string   `json:"service_profile_id,omitempty"`
	AuthSchemes      []string `json:"auth_schemes,omitempty"`
	PreferredSCSCF   string   `json:"preferred_scscf,omitempty"`
}

// SMSProfile controls SMS services.
type SMSProfile struct {
	Enabled  bool `json:"enabled"`
	MOBarred bool `json:"mo_barred,omitempty"`
	MTBarred bool `json:"mt_barred,omitempty"`
}

// Barring holds operator-determined barring settings.
type Barring struct {
	AllPacket     bool   `json:"all_packet,omitempty"`
	RoamerHPLMNAP bool   `json:"roamer_hplmn_ap,omitempty"`
	RoamerVPLMNAP bool   `json:"roamer_vplmn_ap,omitempty"`
	AllOutgoing   bool   `json:"all_outgoing,omitempty"`
	International bool   `json:"international,omitempty"`
	HPLMNSpecific uint32 `json:"hplmn_specific,omitempty"`
}

// RoamingProfile is the subscriber's own roaming permission.
type RoamingProfile struct {
	Allowed        bool     `json:"allowed"`
	AllowedMembers []string `json:"allowed_members,omitempty"` // empty = per agreements
}

// Subscriber is one USIM/ISIM subscription owned by a member.
type Subscriber struct {
	IMSI       string            `json:"imsi"`
	MemberID   string            `json:"member_id"`
	MSISDN     string            `json:"msisdn,omitempty"`
	AMSISDNs   []string          `json:"additional_msisdns,omitempty"`
	Status     string            `json:"status"` // active | barred | suspended
	Test       bool              `json:"test,omitempty"`
	Label      string            `json:"label,omitempty"`
	Auth       AuthProfile       `json:"auth"`
	EPS        EPSProfile        `json:"eps"`
	IMS        IMSProfile        `json:"ims"`
	SMS        SMSProfile        `json:"sms"`
	NonEPC     bool              `json:"non_3gpp"`
	Barring    Barring           `json:"barring"`
	Roaming    RoamingProfile    `json:"roaming"`
	IMEILock   string            `json:"imei_lock,omitempty"`
	Notes      string            `json:"notes,omitempty"`
	ICCID      string            `json:"iccid,omitempty"`
	SIM        *SIMInfo          `json:"sim,omitempty"`
	FiveG      FiveGProfile      `json:"5g"`
	Attributes map[string]string `json:"attributes,omitempty"`
	// UsagePolicy names the fair usage allowance the PCRF enforces.
	UsagePolicy string `json:"usage_policy,omitempty"`
	Meta
}

func (s *Subscriber) DocKind() string   { return KindSubscriber }
func (s *Subscriber) DocID() string     { return s.IMSI }
func (s *Subscriber) DocMember() string { return s.MemberID }
func (s *Subscriber) DocMeta() *Meta    { return &s.Meta }
func (s *Subscriber) DocStatus() string { return s.Status }
func (s *Subscriber) DocSearch() string {
	parts := []string{s.IMSI, s.MSISDN, s.Label, s.IMS.IMPI, s.ICCID}
	for _, u := range s.IMS.IMPUs {
		parts = append(parts, u.URI)
	}
	return strings.ToLower(strings.Join(parts, " "))
}
func (s *Subscriber) DocKeys() []Key {
	var k []Key
	if s.MSISDN != "" {
		k = append(k, Key{"msisdn", s.MSISDN})
	}
	for _, a := range s.AMSISDNs {
		k = append(k, Key{"msisdn", a})
	}
	if s.IMS.IMPI != "" {
		k = append(k, Key{"impi", strings.ToLower(s.IMS.IMPI)})
	}
	for _, u := range s.IMS.IMPUs {
		if u.Wildcard == "" {
			k = append(k, Key{"impu", NormalizeIMPU(u.URI)})
		} else {
			k = append(k, Key{"impu_wildcard", u.Wildcard})
		}
	}
	return k
}

// Active reports whether the subscription may be served.
func (s *Subscriber) Active() bool { return s.Status == "" || s.Status == "active" }

// NormalizeIMPU lower-cases the scheme and host part of a SIP/TEL URI.
func NormalizeIMPU(u string) string {
	u = strings.TrimSpace(u)
	if i := strings.IndexByte(u, ';'); i >= 0 && strings.HasPrefix(strings.ToLower(u), "tel:") {
		u = u[:i]
	}
	if at := strings.LastIndexByte(u, '@'); at >= 0 {
		return strings.ToLower(u[:4]) + u[4:at] + strings.ToLower(u[at:])
	}
	if len(u) >= 4 {
		return strings.ToLower(u[:4]) + u[4:]
	}
	return u
}

// SecretDoc wraps sealed secrets for replication.
type SecretDoc struct {
	IMSI     string `json:"imsi"`
	MemberID string `json:"member_id"`
	Sealed   string `json:"sealed"`
	Meta
}

func (s *SecretDoc) DocKind() string   { return KindSecret }
func (s *SecretDoc) DocID() string     { return s.IMSI }
func (s *SecretDoc) DocMember() string { return s.MemberID }
func (s *SecretDoc) DocMeta() *Meta    { return &s.Meta }
func (s *SecretDoc) DocKeys() []Key    { return nil }
func (s *SecretDoc) DocStatus() string { return "" }
func (s *SecretDoc) DocSearch() string { return "" }

// APNProfile is a reusable APN configuration (TS 29.272 APN-Configuration).
type APNProfile struct {
	ID                         string   `json:"id"`
	MemberID                   string   `json:"member_id"`
	APN                        string   `json:"apn"`
	ContextID                  uint32   `json:"context_id"`
	PDNType                    string   `json:"pdn_type"` // ipv4 | ipv6 | ipv4v6 | ipv4_or_ipv6 | non_ip | ethernet
	QCI                        uint32   `json:"qci"`
	ARPPriority                uint32   `json:"arp_priority"`
	PreemptionCapability       bool     `json:"preemption_capability"`
	PreemptionVulnerability    bool     `json:"preemption_vulnerability"`
	AMBRUL                     uint64   `json:"ambr_ul"`
	AMBRDL                     uint64   `json:"ambr_dl"`
	ChargingCharacteristics    string   `json:"charging_characteristics,omitempty"`
	VPLMNDynamicAddressAllowed bool     `json:"vplmn_dynamic_address_allowed"`
	PGWAllocation              string   `json:"pgw_allocation,omitempty"` // dynamic | static
	PGWHost                    string   `json:"pgw_host,omitempty"`
	PGWRealm                   string   `json:"pgw_realm,omitempty"`
	PGWAddress                 string   `json:"pgw_address,omitempty"`
	Interworking5GS            bool     `json:"interworking_5gs,omitempty"`
	QoSSubscribed              string   `json:"qos_subscribed,omitempty"` // hex, S6d GPRS QoS
	ChargingRules              []string `json:"charging_rules,omitempty"`
	NBIoT                      bool     `json:"nbiot,omitempty"`
	SCEFID                     string   `json:"scef_id,omitempty"`
	SCEFRealm                  string   `json:"scef_realm,omitempty"`
	NIDDMechanism              *uint32  `json:"nidd_mechanism,omitempty"`
	RDSIndicator               *uint32  `json:"rds_indicator,omitempty"`
	PreferredDataMode          *uint32  `json:"preferred_data_mode,omitempty"`
	Description                string   `json:"description,omitempty"`
	Meta
}

func (a *APNProfile) DocKind() string   { return KindAPN }
func (a *APNProfile) DocID() string     { return a.ID }
func (a *APNProfile) DocMember() string { return a.MemberID }
func (a *APNProfile) DocMeta() *Meta    { return &a.Meta }
func (a *APNProfile) DocKeys() []Key    { return nil }
func (a *APNProfile) DocStatus() string { return "" }
func (a *APNProfile) DocSearch() string { return strings.ToLower(a.ID + " " + a.APN) }

// SPT is a service point trigger (TS 29.228 Annex B).
type SPT struct {
	Group             int    `json:"group"`
	Negated           bool   `json:"negated,omitempty"`
	Method            string `json:"method,omitempty"`
	RequestURI        string `json:"request_uri,omitempty"`
	SessionCase       *int   `json:"session_case,omitempty"`
	Header            string `json:"header,omitempty"`
	HeaderContent     string `json:"header_content,omitempty"`
	SDPLine           string `json:"sdp_line,omitempty"`
	SDPContent        string `json:"sdp_content,omitempty"`
	RegistrationTypes []int  `json:"registration_types,omitempty"`
}

// IFC is an initial filter criterion.
type IFC struct {
	Name                    string `json:"name,omitempty"`
	Priority                int    `json:"priority"`
	ProfilePartIndicator    *int   `json:"profile_part_indicator,omitempty"`
	ConditionTypeCNF        bool   `json:"condition_type_cnf"`
	SPTs                    []SPT  `json:"spts,omitempty"`
	ServerName              string `json:"server_name"`
	DefaultHandling         int    `json:"default_handling"`
	ServiceInfo             string `json:"service_info,omitempty"`
	IncludeRegisterRequest  bool   `json:"include_register_request,omitempty"`
	IncludeRegisterResponse bool   `json:"include_register_response,omitempty"`
}

// IMSServiceProfile is a reusable set of iFCs and media policy.
type IMSServiceProfile struct {
	ID                       string `json:"id"`
	MemberID                 string `json:"member_id"`
	Name                     string `json:"name"`
	IFCs                     []IFC  `json:"ifcs"`
	SharedIFCSets            []int  `json:"shared_ifc_sets,omitempty"`
	SubscribedMediaProfileID *int   `json:"subscribed_media_profile_id,omitempty"`
	// XMLTemplate is a raw ServiceProfile body (PublicIdentity and
	// InitialFilterCriteria elements) with {imsi} {msisdn} {mcc} {mnc}
	// placeholders, compatible with VectorCore and PyHSS iFC templates.
	XMLTemplate string `json:"xml_template,omitempty"`
	Meta
}

func (p *IMSServiceProfile) DocKind() string   { return KindIMSProfile }
func (p *IMSServiceProfile) DocID() string     { return p.ID }
func (p *IMSServiceProfile) DocMember() string { return p.MemberID }
func (p *IMSServiceProfile) DocMeta() *Meta    { return &p.Meta }
func (p *IMSServiceProfile) DocKeys() []Key    { return nil }
func (p *IMSServiceProfile) DocStatus() string { return "" }
func (p *IMSServiceProfile) DocSearch() string { return strings.ToLower(p.ID + " " + p.Name) }

// RoamingServices are the services a roaming agreement covers.
type RoamingServices struct {
	Data  bool `json:"data"`
	Voice bool `json:"voice"`
	SMS   bool `json:"sms"`
}

// RoamingAgreement permits subscribers of HomeMember to use the network of
// VisitedMember. Agreements progress proposed → testing → active.
type RoamingAgreement struct {
	ID            string          `json:"id"`
	HomeMember    string          `json:"home_member"`
	VisitedMember string          `json:"visited_member,omitempty"`
	VisitedPLMNs  []PLMN          `json:"visited_plmns,omitempty"` // external (non-member) partners
	Status        string          `json:"status"`                  // proposed | testing | active | suspended
	Services      RoamingServices `json:"services"`
	LocalBreakout bool            `json:"local_breakout"`
	ValidFrom     *time.Time      `json:"valid_from,omitempty"`
	ValidUntil    *time.Time      `json:"valid_until,omitempty"`
	Notes         string          `json:"notes,omitempty"`
	Meta
}

func (r *RoamingAgreement) DocKind() string   { return KindRoaming }
func (r *RoamingAgreement) DocID() string     { return r.ID }
func (r *RoamingAgreement) DocMember() string { return r.HomeMember }
func (r *RoamingAgreement) DocMeta() *Meta    { return &r.Meta }
func (r *RoamingAgreement) DocKeys() []Key    { return nil }
func (r *RoamingAgreement) DocStatus() string { return r.Status }
func (r *RoamingAgreement) DocSearch() string {
	return strings.ToLower(r.ID + " " + r.HomeMember + " " + r.VisitedMember)
}

// Equipment is an EIR entry for an IMEI (14 digits) or TAC (8 digits).
type Equipment struct {
	IMEI     string `json:"imei"`
	MemberID string `json:"member_id,omitempty"`
	Status   string `json:"status"` // whitelisted | blacklisted | greylisted
	Reason   string `json:"reason,omitempty"`
	IMSI     string `json:"imsi,omitempty"`
	Regex    bool   `json:"regex,omitempty"`
	Meta
}

func (e *Equipment) DocKind() string { return KindEquipment }
func (e *Equipment) DocID() string {
	id := e.MemberID + "/" + e.IMEI
	if e.IMSI != "" {
		id += "@" + e.IMSI
	}
	return id
}
func (e *Equipment) DocMember() string { return e.MemberID }
func (e *Equipment) DocMeta() *Meta    { return &e.Meta }
func (e *Equipment) DocKeys() []Key    { return nil }
func (e *Equipment) DocStatus() string { return e.Status }
func (e *Equipment) DocSearch() string { return e.IMEI + " " + strings.ToLower(e.Reason) }

// ActiveAPN records a PDN connection reported by NOR (TS 29.272 §7.2.17).
type ActiveAPN struct {
	ContextID  uint32 `json:"context_id"`
	APN        string `json:"apn"`
	PGWHost    string `json:"pgw_host,omitempty"`
	PGWRealm   string `json:"pgw_realm,omitempty"`
	PGWAddress string `json:"pgw_address,omitempty"`
}

// MWDEntry is a message-waiting-data entry for S6c alerting.
type MWDEntry struct {
	SCAddress string `json:"sc_address"`
	Host      string `json:"host,omitempty"`
	Realm     string `json:"realm,omitempty"`
}

// EPSState is the dynamic EPS/GPRS serving state of a subscriber.
type EPSState struct {
	IMSI              string      `json:"imsi"`
	MemberID          string      `json:"member_id"`
	MMEHost           string      `json:"mme_host,omitempty"`
	MMERealm          string      `json:"mme_realm,omitempty"`
	MMENumberForMTSMS string      `json:"mme_number_for_mt_sms,omitempty"`
	SMSInMME          bool        `json:"sms_in_mme,omitempty"`
	SGSNHost          string      `json:"sgsn_host,omitempty"`
	SGSNRealm         string      `json:"sgsn_realm,omitempty"`
	SGSNNumber        string      `json:"sgsn_number,omitempty"`
	VisitedPLMN       string      `json:"visited_plmn,omitempty"`
	RATType           uint32      `json:"rat_type,omitempty"`
	IMEI              string      `json:"imei,omitempty"`
	SoftwareVersion   string      `json:"software_version,omitempty"`
	UESRVCC           *bool       `json:"ue_srvcc,omitempty"`
	IMSVoPS           *uint32     `json:"ims_vops,omitempty"`
	ULRFlags          uint32      `json:"ulr_flags,omitempty"`
	MMEUpdatedAt      *time.Time  `json:"mme_updated_at,omitempty"`
	SGSNUpdatedAt     *time.Time  `json:"sgsn_updated_at,omitempty"`
	PurgedMME         bool        `json:"purged_mme,omitempty"`
	PurgedSGSN        bool        `json:"purged_sgsn,omitempty"`
	ActiveAPNs        []ActiveAPN `json:"active_apns,omitempty"`
	MWD               []MWDEntry  `json:"mwd,omitempty"`
	MNRF              bool        `json:"mnrf,omitempty"`
	LastAuthAt        *time.Time  `json:"last_auth_at,omitempty"`
	LastAuthPLMN      string      `json:"last_auth_plmn,omitempty"`
	LastAuthHost      string      `json:"last_auth_host,omitempty"`
	ResyncCount       int         `json:"resync_count,omitempty"`
	AAAHost           string      `json:"aaa_host,omitempty"`
	AAARealm          string      `json:"aaa_realm,omitempty"`
	AAAUpdatedAt      *time.Time  `json:"aaa_updated_at,omitempty"`
	VLRName           string      `json:"vlr_name,omitempty"`
	VLRUpdatedAt      *time.Time  `json:"vlr_updated_at,omitempty"`
	GSUPSGSN          string      `json:"gsup_sgsn,omitempty"`
	GSUPSGSNUpdatedAt *time.Time  `json:"gsup_sgsn_updated_at,omitempty"`
	Location          *Location   `json:"location,omitempty"`
	AMFInstanceID     string      `json:"amf_instance_id,omitempty"`
	AMFDeregURI       string      `json:"amf_dereg_uri,omitempty"`
	AMFUpdatedAt      *time.Time  `json:"amf_updated_at,omitempty"`
	LastAuth5G        *time.Time  `json:"last_auth_5g,omitempty"`
	AMFGUAMI          string      `json:"amf_guami,omitempty"`
	SMFRegistrations  []SMFReg    `json:"smf_registrations,omitempty"`
	Meta
}

// SMFReg is a 5G PDU session registered by an SMF (Nudm_UECM).
type SMFReg struct {
	PDUSessionID  int        `json:"pdu_session_id"`
	DNN           string     `json:"dnn"`
	SNSSAI        *SNSSAI    `json:"snssai,omitempty"`
	SMFInstanceID string     `json:"smf_instance_id"`
	PLMN          string     `json:"plmn,omitempty"`
	At            *time.Time `json:"at,omitempty"`
}

func (e *EPSState) DocKind() string   { return KindEPSState }
func (e *EPSState) DocID() string     { return e.IMSI }
func (e *EPSState) DocMember() string { return e.MemberID }
func (e *EPSState) DocMeta() *Meta    { return &e.Meta }
func (e *EPSState) DocKeys() []Key    { return nil }
func (e *EPSState) DocStatus() string {
	if e.MMEHost != "" && !e.PurgedMME || e.VLRName != "" || e.GSUPSGSN != "" || e.AMFInstanceID != "" {
		return "attached"
	}
	return "detached"
}
func (e *EPSState) DocSearch() string { return strings.ToLower(e.MMEHost + " " + e.VisitedPLMN) }

// IMSState is the dynamic IMS registration state of a subscriber.
type IMSState struct {
	IMSI           string            `json:"imsi"`
	MemberID       string            `json:"member_id"`
	SCSCFName      string            `json:"scscf_name,omitempty"`
	SCSCFHost      string            `json:"scscf_host,omitempty"`
	SCSCFRealm     string            `json:"scscf_realm,omitempty"`
	Registrations  map[string]string `json:"registrations,omitempty"` // IMPU -> registered | unregistered
	VisitedNetwork string            `json:"visited_network,omitempty"`
	AuthScheme     string            `json:"auth_scheme,omitempty"`
	RegisteredAt   *time.Time        `json:"registered_at,omitempty"`
	Meta
}

func (s *IMSState) DocKind() string   { return KindIMSState }
func (s *IMSState) DocID() string     { return s.IMSI }
func (s *IMSState) DocMember() string { return s.MemberID }
func (s *IMSState) DocMeta() *Meta    { return &s.Meta }
func (s *IMSState) DocKeys() []Key    { return nil }
func (s *IMSState) DocStatus() string {
	for _, v := range s.Registrations {
		if v == "registered" {
			return "registered"
		}
	}
	if len(s.Registrations) > 0 {
		return "unregistered"
	}
	return "not_registered"
}
func (s *IMSState) DocSearch() string { return strings.ToLower(s.SCSCFName) }

// ShRepository is Sh transparent (repository) data.
type ShRepository struct {
	IMPU              string `json:"impu"`
	MemberID          string `json:"member_id"`
	ServiceIndication string `json:"service_indication"`
	SequenceNumber    uint32 `json:"sequence_number"`
	Data              string `json:"data"`
	Meta
}

func (r *ShRepository) DocKind() string   { return KindShRepository }
func (r *ShRepository) DocID() string     { return NormalizeIMPU(r.IMPU) + "|" + r.ServiceIndication }
func (r *ShRepository) DocMember() string { return r.MemberID }
func (r *ShRepository) DocMeta() *Meta    { return &r.Meta }
func (r *ShRepository) DocKeys() []Key    { return nil }
func (r *ShRepository) DocStatus() string { return "" }
func (r *ShRepository) DocSearch() string { return strings.ToLower(r.IMPU) }

// ShSubscription records an AS subscription to notifications (SNR).
type ShSubscription struct {
	ID                 string    `json:"id"`
	IMPU               string    `json:"impu"`
	MemberID           string    `json:"member_id"`
	ASHost             string    `json:"as_host"`
	ASRealm            string    `json:"as_realm"`
	DataReferences     []int     `json:"data_references"`
	ServiceIndications []string  `json:"service_indications,omitempty"`
	Expiry             time.Time `json:"expiry"`
	Meta
}

func (s *ShSubscription) DocKind() string   { return KindShSubscription }
func (s *ShSubscription) DocID() string     { return s.ID }
func (s *ShSubscription) DocMember() string { return s.MemberID }
func (s *ShSubscription) DocMeta() *Meta    { return &s.Meta }
func (s *ShSubscription) DocKeys() []Key    { return nil }
func (s *ShSubscription) DocStatus() string { return "" }
func (s *ShSubscription) DocSearch() string { return strings.ToLower(s.IMPU + " " + s.ASHost) }

// Roles for operator accounts.
const (
	RoleAdmin    = "admin"
	RoleOperator = "operator"
	RoleViewer   = "viewer"
)

// User is an operator account. MemberID "" means federation-wide scope.
type User struct {
	Username     string     `json:"username"`
	Name         string     `json:"name"`
	Role         string     `json:"role"`
	MemberID     string     `json:"member_id,omitempty"`
	PasswordHash string     `json:"password_hash,omitempty"`
	Disabled     bool       `json:"disabled,omitempty"`
	LastLogin    *time.Time `json:"last_login,omitempty"`
	Meta
}

func (u *User) DocKind() string   { return KindUser }
func (u *User) DocID() string     { return u.Username }
func (u *User) DocMember() string { return u.MemberID }
func (u *User) DocMeta() *Meta    { return &u.Meta }
func (u *User) DocKeys() []Key    { return nil }
func (u *User) DocStatus() string { return u.Role }
func (u *User) DocSearch() string { return strings.ToLower(u.Username + " " + u.Name) }

// APIKey is a hashed bearer token for automation.
type APIKey struct {
	ID       string     `json:"id"`
	Name     string     `json:"name"`
	Role     string     `json:"role"`
	MemberID string     `json:"member_id,omitempty"`
	Hash     string     `json:"hash"`
	Prefix   string     `json:"prefix"`
	LastUsed *time.Time `json:"last_used,omitempty"`
	Meta
}

func (k *APIKey) DocKind() string   { return KindAPIKey }
func (k *APIKey) DocID() string     { return k.ID }
func (k *APIKey) DocMember() string { return k.MemberID }
func (k *APIKey) DocMeta() *Meta    { return &k.Meta }
func (k *APIKey) DocKeys() []Key    { return []Key{{"api_key", k.Hash}} }
func (k *APIKey) DocStatus() string { return k.Role }
func (k *APIKey) DocSearch() string { return strings.ToLower(k.Name) }

// AuditEntry records one provisioning or operational action.
type AuditEntry struct {
	ID       int64     `json:"id"`
	Time     time.Time `json:"time"`
	Actor    string    `json:"actor"`
	MemberID string    `json:"member_id,omitempty"`
	Action   string    `json:"action"`
	Entity   string    `json:"entity"`
	EntityID string    `json:"entity_id"`
	Detail   string    `json:"detail,omitempty"`
	Site     string    `json:"site,omitempty"`
}

// SIMInfo describes the physical or embedded SIM (non-secret).
type SIMInfo struct {
	Vendor string `json:"vendor,omitempty"`
	Batch  string `json:"batch,omitempty"`
	ESIM   bool   `json:"esim,omitempty"`
}

// SNSSAI is a 5G network slice identifier.
type SNSSAI struct {
	SST int    `json:"sst"`
	SD  string `json:"sd,omitempty"`
}

// FiveGProfile is the 5GS subscription served over Nudm.
type FiveGProfile struct {
	Enabled    bool     `json:"enabled"`
	NSSAI      []SNSSAI `json:"nssai,omitempty"`
	AuthMethod string   `json:"auth_method,omitempty"` // 5G_AKA | EAP_AKA_PRIME
}

// Location is the last reported serving cell.
type Location struct {
	ECGI     string     `json:"ecgi,omitempty"`
	ENodeBID string     `json:"enodeb_id,omitempty"`
	CellID   string     `json:"cell_id,omitempty"`
	TAC      string     `json:"tac,omitempty"`
	MCC      string     `json:"mcc,omitempty"`
	MNC      string     `json:"mnc,omitempty"`
	At       *time.Time `json:"at,omitempty"`
}

// SIMCard is an inventory record for a SIM or eSIM profile, assigned or not.
// Its key material lives in the SecretDoc with the same IMSI.
type SIMCard struct {
	IMSI     string `json:"imsi"`
	ICCID    string `json:"iccid,omitempty"`
	MemberID string `json:"member_id"`
	Vendor   string `json:"vendor,omitempty"`
	Batch    string `json:"batch,omitempty"`
	ESIM     bool   `json:"esim,omitempty"`
	Notes    string `json:"notes,omitempty"`
	// Authentication settings that travel with the card's keys.
	Algorithm string `json:"algorithm,omitempty"`
	AMF       string `json:"amf,omitempty"`
	OPType    string `json:"op_type,omitempty"`
	Meta
}

func (c *SIMCard) DocKind() string   { return KindSIM }
func (c *SIMCard) DocID() string     { return c.IMSI }
func (c *SIMCard) DocMember() string { return c.MemberID }
func (c *SIMCard) DocMeta() *Meta    { return &c.Meta }
func (c *SIMCard) DocStatus() string {
	if c.ESIM {
		return "esim"
	}
	return "uicc"
}
func (c *SIMCard) DocSearch() string {
	return strings.ToLower(c.IMSI + " " + c.ICCID + " " + c.Batch + " " + c.Vendor)
}
func (c *SIMCard) DocKeys() []Key {
	if c.ICCID == "" {
		return nil
	}
	return []Key{{"iccid", c.ICCID}}
}

// RuleFlow is one packet filter of a charging rule.
type RuleFlow struct {
	Description string `json:"description"`         // IPFilterRule
	Direction   string `json:"direction,omitempty"` // downlink | uplink | bidirectional
}

// ChargingRule is a predefined PCC rule (TS 29.212) installed by the PCRF.
type ChargingRule struct {
	ID                      string     `json:"id"`
	MemberID                string     `json:"member_id,omitempty"`
	Name                    string     `json:"name"`
	QCI                     uint32     `json:"qci"`
	ARPPriority             uint32     `json:"arp_priority"`
	PreemptionCapability    bool       `json:"preemption_capability"`
	PreemptionVulnerability bool       `json:"preemption_vulnerability"`
	MBRUL                   uint64     `json:"mbr_ul,omitempty"`
	MBRDL                   uint64     `json:"mbr_dl,omitempty"`
	GBRUL                   uint64     `json:"gbr_ul,omitempty"`
	GBRDL                   uint64     `json:"gbr_dl,omitempty"`
	Precedence              uint32     `json:"precedence"`
	RatingGroup             uint32     `json:"rating_group,omitempty"`
	Flows                   []RuleFlow `json:"flows,omitempty"`
	Meta
}

func (r *ChargingRule) DocKind() string   { return KindChargingRule }
func (r *ChargingRule) DocID() string     { return r.ID }
func (r *ChargingRule) DocMember() string { return r.MemberID }
func (r *ChargingRule) DocMeta() *Meta    { return &r.Meta }
func (r *ChargingRule) DocKeys() []Key    { return nil }
func (r *ChargingRule) DocStatus() string { return "" }
func (r *ChargingRule) DocSearch() string { return strings.ToLower(r.ID + " " + r.Name) }

// PolicySession is a Gx IP-CAN session held by the PCRF.
type PolicySession struct {
	ID           string     `json:"id"` // Gx Session-Id
	IMSI         string     `json:"imsi"`
	MSISDN       string     `json:"msisdn,omitempty"`
	MemberID     string     `json:"member_id"`
	APN          string     `json:"apn"`
	UEIPv4       string     `json:"ue_ipv4,omitempty"`
	UEIPv6Prefix string     `json:"ue_ipv6_prefix,omitempty"`
	PGWHost      string     `json:"pgw_host"`
	PGWRealm     string     `json:"pgw_realm"`
	RATType      uint32     `json:"rat_type,omitempty"`
	Rules        []string   `json:"rules,omitempty"`
	RxSessions   []string   `json:"rx_sessions,omitempty"`
	LastUpdate   *time.Time `json:"last_update,omitempty"`
	Emergency    bool       `json:"emergency,omitempty"`
	IMEI         string     `json:"imei,omitempty"`
	// Fair usage monitoring state.
	UsagePolicy  string `json:"usage_policy,omitempty"`
	Throttled    bool   `json:"throttled,omitempty"`
	ProfileULBps uint64 `json:"profile_ambr_ul,omitempty"`
	ProfileDLBps uint64 `json:"profile_ambr_dl,omitempty"`
	Meta
}

func (p *PolicySession) DocKind() string   { return KindPolicySession }
func (p *PolicySession) DocID() string     { return p.ID }
func (p *PolicySession) DocMember() string { return p.MemberID }
func (p *PolicySession) DocMeta() *Meta    { return &p.Meta }
func (p *PolicySession) DocStatus() string { return strings.ToLower(p.APN) }
func (p *PolicySession) DocSearch() string {
	return strings.ToLower(p.IMSI + " " + p.MSISDN + " " + p.UEIPv4 + " " + p.UEIPv6Prefix + " " + p.APN)
}

// DocKeys binds the session to its UE addresses so Rx can find it.
func (p *PolicySession) DocKeys() []Key {
	var k []Key
	if p.UEIPv4 != "" {
		k = append(k, Key{"ue_ipv4", p.UEIPv4})
	}
	if p.UEIPv6Prefix != "" {
		k = append(k, Key{"ue_ipv6", p.UEIPv6Prefix})
	}
	return k
}

// RxSession is an application function (P-CSCF) session bound to a Gx session.
type RxSession struct {
	ID          string   `json:"id"` // Rx Session-Id
	GxSessionID string   `json:"gx_session_id"`
	IMSI        string   `json:"imsi"`
	MemberID    string   `json:"member_id"`
	AFHost      string   `json:"af_host"`
	AFRealm     string   `json:"af_realm"`
	Rules       []string `json:"rules,omitempty"`
	Media       []string `json:"media,omitempty"`
	Signalling  bool     `json:"signalling,omitempty"`
	Meta
}

func (r *RxSession) DocKind() string   { return KindRxSession }
func (r *RxSession) DocID() string     { return r.ID }
func (r *RxSession) DocMember() string { return r.MemberID }
func (r *RxSession) DocMeta() *Meta    { return &r.Meta }
func (r *RxSession) DocKeys() []Key    { return nil }
func (r *RxSession) DocStatus() string { return "" }
func (r *RxSession) DocSearch() string { return strings.ToLower(r.IMSI + " " + r.GxSessionID) }
