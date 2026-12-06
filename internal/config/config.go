// Package config loads the HSS configuration from YAML with environment
// variable overrides (HSS_*), suitable for Kubernetes ConfigMaps and Secrets.
package config

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"lodestarnetworks.co.uk/hyperion/internal/diameter"
	"lodestarnetworks.co.uk/hyperion/internal/federation"
)

// Duration parses Go duration strings in YAML.
type Duration struct{ time.Duration }

// UnmarshalYAML implements yaml.Unmarshaler.
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	v, err := time.ParseDuration(n.Value)
	if err != nil {
		return err
	}
	d.Duration = v
	return nil
}

// MarshalYAML renders the duration string.
func (d Duration) MarshalYAML() (any, error) { return d.String(), nil }

// MarshalJSON renders the duration string.
func (d Duration) MarshalJSON() ([]byte, error) { return []byte(strconv.Quote(d.String())), nil }

// TLSFiles points at PEM files.
type TLSFiles struct {
	Cert     string `yaml:"cert" json:"cert,omitempty"`
	Key      string `yaml:"key" json:"key,omitempty"`
	ClientCA string `yaml:"client_ca" json:"client_ca,omitempty"`
	CA       string `yaml:"ca" json:"ca,omitempty"`
}

// Listener is a Diameter listening socket.
type Listener struct {
	Transport string    `yaml:"transport" json:"transport"`
	Address   string    `yaml:"address" json:"address"`
	TLS       *TLSFiles `yaml:"tls" json:"tls,omitempty"`
}

// Peer extends a diameter peer config with TLS files.
type Peer struct {
	diameter.PeerConfig `yaml:",inline"`
	TLSFiles            *TLSFiles `yaml:"tls" json:"tls,omitempty"`
}

// Diameter configures the Diameter node.
type Diameter struct {
	OriginHost        string           `yaml:"origin_host" json:"origin_host"`
	OriginRealm       string           `yaml:"origin_realm" json:"origin_realm"`
	Aliases           []string         `yaml:"host_aliases" json:"host_aliases,omitempty"`
	HostIPs           []string         `yaml:"host_ips" json:"host_ips,omitempty"`
	ProductName       string           `yaml:"product_name" json:"product_name"`
	Listen            []Listener       `yaml:"listen" json:"listen"`
	Peers             []Peer           `yaml:"peers" json:"peers"`
	Routes            []diameter.Route `yaml:"routes" json:"routes"`
	AllowUnknownPeers bool             `yaml:"allow_unknown_peers" json:"allow_unknown_peers"`
	WatchdogInterval  Duration         `yaml:"watchdog_interval" json:"watchdog_interval"`
	RequestTimeout    Duration         `yaml:"request_timeout" json:"request_timeout"`
	MaxInflight       int              `yaml:"max_inflight" json:"max_inflight"`
	DSCP              int              `yaml:"dscp" json:"dscp,omitempty"` // DiffServ code point for Diameter sockets (e.g. 26 = AF31)
}

// Site identifies this deployment within a multi-site federation.
type Site struct {
	ID     string `yaml:"id" json:"id"`
	Name   string `yaml:"name" json:"name"`
	Region string `yaml:"region" json:"region"`
}

// Auth tunes authentication vector generation (TS 33.102 Annex C).
type Auth struct {
	IndBits       uint `yaml:"ind_bits" json:"ind_bits"`
	IndBase       uint `yaml:"ind_base" json:"ind_base"`
	IndCount      uint `yaml:"ind_count" json:"ind_count"`
	MaxVectors    int  `yaml:"max_vectors" json:"max_vectors"`
	DefaultResync bool `yaml:"-" json:"-"`
}

// Database selects the persistence backend.
type Database struct {
	Driver string `yaml:"driver" json:"driver"`
	DSN    string `yaml:"dsn" json:"-"`
}

// Security holds secrets and session settings.
type Security struct {
	MasterKey     string   `yaml:"master_key" json:"-"`
	MasterKeyFile string   `yaml:"master_key_file" json:"-"`
	AdminUser     string   `yaml:"admin_user" json:"admin_user"`
	AdminPassword string   `yaml:"admin_password" json:"-"`
	SessionTTL    Duration `yaml:"session_ttl" json:"session_ttl"`
	CookieSecure  bool     `yaml:"cookie_secure" json:"cookie_secure"`
}

// HTTP configures the operator API, web console and probes.
type HTTP struct {
	Listen        string    `yaml:"listen" json:"listen"`
	MetricsListen string    `yaml:"metrics_listen" json:"metrics_listen"`
	TLS           *TLSFiles `yaml:"tls" json:"tls,omitempty"`
}

// SitePeer is a remote site to replicate from.
type SitePeer struct {
	ID  string `yaml:"id" json:"id"`
	URL string `yaml:"url" json:"url"`
}

// Replication configures active-active multi-site data replication.
type Replication struct {
	Enabled   bool       `yaml:"enabled" json:"enabled"`
	Token     string     `yaml:"token" json:"-"`
	Peers     []SitePeer `yaml:"peers" json:"peers"`
	Interval  Duration   `yaml:"interval" json:"interval"`
	Retention Duration   `yaml:"retention" json:"retention"`
}

// HNKey is a home network key for 5G SUCI de-concealment.
type HNKey struct {
	ID         int    `yaml:"id" json:"id"`
	Scheme     int    `yaml:"scheme" json:"scheme"`
	PrivateKey string `yaml:"private_key" json:"-"`
}

// EIR configures equipment identity checks.
type EIR struct {
	UnknownStatus string `yaml:"unknown_status" json:"unknown_status"` // whitelisted | greylisted | blacklisted | unknown
}

// PCRF configures the Gx/Rx policy and charging rules function (TS 29.212,
// TS 29.214) that gives VoLTE and video calls dedicated GBR bearers.
type PCRF struct {
	Enabled bool `yaml:"enabled" json:"enabled"`
	// UplinkFlowMode "flip" rewrites Rx "permit in" uplink filters into the
	// Gx form "permit out … from <remote> to <UE>" with Flow-Direction
	// UPLINK (TS 29.212 §5.4.2); "keep" passes them through unchanged.
	UplinkFlowMode string   `yaml:"uplink_flow_mode" json:"uplink_flow_mode"`
	AudioQCI       uint32   `yaml:"audio_qci" json:"audio_qci"`
	VideoQCI       uint32   `yaml:"video_qci" json:"video_qci"`
	OtherQCI       uint32   `yaml:"other_qci" json:"other_qci"`
	MediaARP       uint32   `yaml:"media_arp_priority" json:"media_arp_priority"`
	IPv6Prefixes   []string `yaml:"ue_ipv6_prefixes" json:"ue_ipv6_prefixes,omitempty"` // optional allow-list for Rx binding
	RARTimeout     Duration `yaml:"rar_timeout" json:"rar_timeout"`
	// EmergencyAPNs are accepted for any UE, including unknown and
	// SIM-less devices, with QCI 5 and ARP priority 1 (TS 23.401 §4.3.12).
	EmergencyAPNs []string `yaml:"emergency_apns" json:"emergency_apns,omitempty"`
}

// GSUPPeer scopes one OsmoMSC/VLR or OsmoSGSN by its IPA unit name.
type GSUPPeer struct {
	Unit    string   `yaml:"unit" json:"unit"`
	PLMN    string   `yaml:"plmn" json:"plmn,omitempty"`       // serving PLMN, checked against roaming agreements
	Members []string `yaml:"members" json:"members,omitempty"` // member scope; empty or "*" serves every member
}

// GSUP configures the Osmocom GSUP/IPA HLR interface for 2G/3G.
type GSUP struct {
	Enabled        bool       `yaml:"enabled" json:"enabled"`
	Listen         string     `yaml:"listen" json:"listen"`
	UnitName       string     `yaml:"unit_name" json:"unit_name"`
	AllowedSources []string   `yaml:"allowed_sources" json:"allowed_sources,omitempty"` // CIDRs; empty allows any
	AllowedUnits   []string   `yaml:"allowed_units" json:"allowed_units,omitempty"`     // IPA unit names; empty allows any
	MaxVectors     int        `yaml:"max_vectors" json:"max_vectors"`
	DSCP           int        `yaml:"dscp" json:"dscp,omitempty"`
	Peers          []GSUPPeer `yaml:"peers" json:"peers,omitempty"`
	// SMSCRoutes send MO short messages to the SMSC (a GSUP client) whose
	// address starts with Prefix; DefaultSMSC takes the rest and receives
	// READY-FOR-SM when no SMSC is waiting.
	SMSCRoutes  []SMSCRoute `yaml:"smsc_routes" json:"smsc_routes,omitempty"`
	DefaultSMSC string      `yaml:"default_smsc" json:"default_smsc,omitempty"`
	// USSDTimeout ends a USSD dialogue nobody has answered (default 60s).
	USSDTimeout Duration `yaml:"ussd_timeout" json:"ussd_timeout"`
}

// Compat serves other HSSs' native APIs so integrations built against them
// keep working after a migration.
type Compat struct {
	VectorCoreAPI VectorCoreAPI `yaml:"vectorcore_api" json:"vectorcore_api"`
}

// VectorCoreAPI serves VectorCore's read-only native API (GET
// /api/v1/subscriber, /api/v1/ims_subscriber and /api/v1/oam/health) on the
// HTTP listener, authenticated with X-API-Key against the keys in
// APIKeyFiles. Imported subscribers keep their VectorCore ids.
type VectorCoreAPI struct {
	Enabled     bool     `yaml:"enabled" json:"enabled"`
	APIKeyFiles []string `yaml:"api_key_files" json:"api_key_files,omitempty"`
}

// Events configures the subscriber activity log.
type Events struct {
	Retention Duration `yaml:"retention" json:"retention"`
}

// SMSCRoute maps an SMSC address prefix to the IPA name of an SMSC.
type SMSCRoute struct {
	Prefix string `yaml:"prefix" json:"prefix"`
	Unit   string `yaml:"unit" json:"unit"`
}

// UDM configures the 5G UDM service-based interface (TS 29.503) with the
// AUSF-facing authentication service, registered with an NRF (TS 29.510).
type UDM struct {
	Enabled        bool      `yaml:"enabled" json:"enabled"`
	Listen         string    `yaml:"listen" json:"listen"`
	TLS            *TLSFiles `yaml:"tls" json:"tls,omitempty"`
	APIRoot        string    `yaml:"api_root" json:"api_root,omitempty"` // advertised URI, e.g. http://udm.5gc.local:8000
	NRF            string    `yaml:"nrf" json:"nrf,omitempty"`           // NRF apiRoot; empty disables registration
	NFInstanceID   string    `yaml:"nf_instance_id" json:"nf_instance_id,omitempty"`
	Heartbeat      Duration  `yaml:"heartbeat" json:"heartbeat"`
	AllowedSources []string  `yaml:"allowed_sources" json:"allowed_sources,omitempty"`
	DSCP           int       `yaml:"dscp" json:"dscp,omitempty"`
	// AUSF serves Nausf_UEAuthentication (5G-AKA) beside the UDM, and EIR
	// serves N5g-eir_EquipmentIdentityCheck; each registers with the NRF as
	// its own NF instance.
	AUSF bool `yaml:"ausf" json:"ausf"`
	EIR  bool `yaml:"eir" json:"eir"`
}

// FiveG holds 5G settings.
type FiveG struct {
	HNKeys []HNKey `yaml:"home_network_keys" json:"home_network_keys"`
	UDM    UDM     `yaml:"udm" json:"udm"`
}

// Backup configures scheduled encrypted backups and the operation history
// used for rollback.
type Backup struct {
	Directory        string   `yaml:"directory" json:"directory"`
	Interval         Duration `yaml:"interval" json:"interval"` // 0 disables scheduled backups
	Keep             int      `yaml:"keep" json:"keep"`
	HistoryRetention Duration `yaml:"history_retention" json:"history_retention"`
	// KeyFile holds a dedicated 32-byte backup key (hex or base64) or, with
	// Passphrase, a passphrase. Empty uses the master key, so bundles
	// restore wherever the same master key is installed.
	KeyFile    string `yaml:"key_file" json:"-"`
	Passphrase bool   `yaml:"passphrase" json:"passphrase,omitempty"`
}

// Log configures logging.
type Log struct {
	Level  string `yaml:"level" json:"level"`
	Format string `yaml:"format" json:"format"`
}

// Config is the complete HSS configuration.
type Config struct {
	Site        Site              `yaml:"site" json:"site"`
	Diameter    Diameter          `yaml:"diameter" json:"diameter"`
	Database    Database          `yaml:"database" json:"database"`
	Security    Security          `yaml:"security" json:"security"`
	HTTP        HTTP              `yaml:"http" json:"http"`
	Replication Replication       `yaml:"replication" json:"replication"`
	Auth        Auth              `yaml:"auth" json:"auth"`
	Federation  federation.Config `yaml:"federation" json:"federation"`
	EIR         EIR               `yaml:"eir" json:"eir"`
	FiveG       FiveG             `yaml:"5g" json:"5g"`
	PCRF        PCRF              `yaml:"pcrf" json:"pcrf"`
	GSUP        GSUP              `yaml:"gsup" json:"gsup"`
	Backup      Backup            `yaml:"backup" json:"backup"`
	Events      Events            `yaml:"events" json:"events"`
	Compat      Compat            `yaml:"compat" json:"compat"`
	Log         Log               `yaml:"log" json:"log"`
}

// Default returns a configuration suitable for a single-node lab.
func Default() *Config {
	c := &Config{}
	c.Site = Site{ID: "site-1", Name: "Primary site"}
	c.Diameter = Diameter{
		OriginHost: "hss.cnf.local", OriginRealm: "cnf.local", ProductName: "Hyperion HSS",
		Listen:            []Listener{{Transport: "tcp", Address: ":3868"}},
		AllowUnknownPeers: true,
		WatchdogInterval:  Duration{30 * time.Second},
		RequestTimeout:    Duration{5 * time.Second},
		MaxInflight:       4096,
	}
	c.Database = Database{Driver: "sqlite", DSN: "hss.db"}
	c.Security = Security{AdminUser: "admin", SessionTTL: Duration{12 * time.Hour}}
	c.HTTP = HTTP{Listen: ":8080"}
	c.Replication = Replication{Interval: Duration{2 * time.Second}, Retention: Duration{72 * time.Hour}}
	c.Auth = Auth{IndBits: 5, IndBase: 0, IndCount: 8, MaxVectors: 5}
	c.Federation = federation.Config{EnforceNumberRanges: true, EnforceIMSIPrefix: true}
	c.EIR = EIR{UnknownStatus: "whitelisted"}
	c.PCRF = PCRF{UplinkFlowMode: "flip", AudioQCI: 1, VideoQCI: 2, OtherQCI: 8, MediaARP: 2, RARTimeout: Duration{3 * time.Second},
		EmergencyAPNs: []string{"sos"}}
	c.GSUP = GSUP{Listen: ":4222", UnitName: "HLR-HYPERION", MaxVectors: 5, USSDTimeout: Duration{Duration: 60 * time.Second}}
	c.FiveG.UDM = UDM{Listen: ":8000", Heartbeat: Duration{30 * time.Second}, AUSF: true, EIR: true}
	c.Backup = Backup{Interval: Duration{time.Hour}, Keep: 48, HistoryRetention: Duration{30 * 24 * time.Hour}}
	c.Events = Events{Retention: Duration{30 * 24 * time.Hour}}
	c.Log = Log{Level: "info", Format: "json"}
	return c
}

// Load reads a YAML file (optional) and applies environment overrides.
func Load(path string) (*Config, error) {
	c := Default()
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		if err := yaml.Unmarshal(b, c); err != nil {
			return nil, fmt.Errorf("config %s: %w", path, err)
		}
	}
	env := func(k string, dst *string) {
		if v, ok := os.LookupEnv(k); ok {
			*dst = v
		}
	}
	env("HSS_SITE_ID", &c.Site.ID)
	env("HSS_SITE_NAME", &c.Site.Name)
	env("HSS_ORIGIN_HOST", &c.Diameter.OriginHost)
	env("HSS_ORIGIN_REALM", &c.Diameter.OriginRealm)
	env("HSS_DB_DRIVER", &c.Database.Driver)
	env("HSS_DB_DSN", &c.Database.DSN)
	env("HSS_MASTER_KEY", &c.Security.MasterKey)
	env("HSS_MASTER_KEY_FILE", &c.Security.MasterKeyFile)
	env("HSS_ADMIN_USER", &c.Security.AdminUser)
	env("HSS_ADMIN_PASSWORD", &c.Security.AdminPassword)
	env("HSS_HTTP_LISTEN", &c.HTTP.Listen)
	env("HSS_METRICS_LISTEN", &c.HTTP.MetricsListen)
	env("HSS_REPLICATION_TOKEN", &c.Replication.Token)
	env("HSS_LOG_LEVEL", &c.Log.Level)
	env("HSS_BACKUP_DIR", &c.Backup.Directory)
	env("HSS_BACKUP_KEY_FILE", &c.Backup.KeyFile)
	env("HSS_GSUP_LISTEN", &c.GSUP.Listen)
	env("HSS_UDM_LISTEN", &c.FiveG.UDM.Listen)
	if v := os.Getenv("HSS_REPLICATION_PEERS"); v != "" {
		c.Replication.Enabled = true
		c.Replication.Peers = nil
		for _, p := range strings.Split(v, ",") {
			id, url, ok := strings.Cut(strings.TrimSpace(p), "=")
			if ok {
				c.Replication.Peers = append(c.Replication.Peers, SitePeer{ID: id, URL: url})
			}
		}
	}
	if v := os.Getenv("HSS_IND_BASE"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("HSS_IND_BASE: %w", err)
		}
		c.Auth.IndBase = uint(n)
	}
	if v := os.Getenv("HSS_DIAMETER_LISTEN"); v != "" {
		c.Diameter.Listen = nil
		for _, l := range strings.Split(v, ",") {
			tr, addr, ok := strings.Cut(strings.TrimSpace(l), "://")
			if !ok {
				tr, addr = "tcp", l
			}
			c.Diameter.Listen = append(c.Diameter.Listen, Listener{Transport: tr, Address: addr})
		}
	}
	return c, c.Validate()
}

// Validate checks internal consistency.
func (c *Config) Validate() error {
	if c.Diameter.OriginHost == "" || c.Diameter.OriginRealm == "" {
		return fmt.Errorf("diameter.origin_host and diameter.origin_realm are required")
	}
	if c.Auth.IndBits == 0 || c.Auth.IndBits > 10 {
		return fmt.Errorf("auth.ind_bits must be 1-10")
	}
	if c.Auth.IndCount == 0 || c.Auth.IndBase+c.Auth.IndCount > 1<<c.Auth.IndBits {
		return fmt.Errorf("auth.ind_base+ind_count must fit in 2^ind_bits IND slots")
	}
	if c.Auth.MaxVectors <= 0 || c.Auth.MaxVectors > 32 {
		c.Auth.MaxVectors = 5
	}
	for _, d := range []struct {
		name string
		v    int
	}{{"diameter.dscp", c.Diameter.DSCP}, {"gsup.dscp", c.GSUP.DSCP}, {"5g.udm.dscp", c.FiveG.UDM.DSCP}} {
		if d.v < 0 || d.v > 63 {
			return fmt.Errorf("%s must be 0-63", d.name)
		}
	}
	switch c.PCRF.UplinkFlowMode {
	case "", "flip", "keep":
	default:
		return fmt.Errorf("pcrf.uplink_flow_mode must be flip or keep")
	}
	if c.Replication.Enabled && c.Replication.Token == "" {
		return fmt.Errorf("replication.token is required when replication is enabled")
	}
	return nil
}

// MasterKeyBytes resolves the 32-byte sealing key from config, file or env.
// It accepts 64 hex characters or standard base64.
func (c *Config) MasterKeyBytes() ([]byte, error) {
	v := c.Security.MasterKey
	if v == "" && c.Security.MasterKeyFile != "" {
		b, err := os.ReadFile(c.Security.MasterKeyFile)
		if err != nil {
			return nil, err
		}
		v = strings.TrimSpace(string(b))
		if v == "" {
			return nil, fmt.Errorf("configured master key file %s is empty", c.Security.MasterKeyFile)
		}
	}
	if v == "" {
		return nil, nil
	}
	if b, err := hex.DecodeString(v); err == nil && len(b) == 32 {
		return b, nil
	}
	if b, err := base64.StdEncoding.DecodeString(v); err == nil && len(b) == 32 {
		return b, nil
	}
	return nil, fmt.Errorf("master key must be 32 bytes as 64 hex characters or base64")
}
