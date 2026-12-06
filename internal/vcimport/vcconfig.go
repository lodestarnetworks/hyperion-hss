package vcimport

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"lodestarnetworks.co.uk/hyperion/internal/config"
	"lodestarnetworks.co.uk/hyperion/internal/diameter"
	"lodestarnetworks.co.uk/hyperion/internal/model"
)

// VCConfig is a parsed VectorCore hss.yaml.
type VCConfig struct{ m map[string]any }

// LoadConfig reads a VectorCore configuration file.
func LoadConfig(path string) (*VCConfig, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseConfig(b)
}

// ParseConfig parses VectorCore configuration YAML.
func ParseConfig(b []byte) (*VCConfig, error) {
	var m map[string]any
	if err := yaml.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("vectorcore config: %w", err)
	}
	return &VCConfig{m: m}, nil
}

func (c *VCConfig) get(path ...string) any {
	var cur any = c.m
	for _, p := range path {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = mm[p]
	}
	return cur
}

func (c *VCConfig) str(path ...string) string {
	switch v := c.get(path...).(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(v)
	default:
		return fmt.Sprint(v)
	}
}

func (c *VCConfig) num(path ...string) int64 {
	n, _ := strconv.ParseInt(c.str(path...), 10, 64)
	return n
}

func (c *VCConfig) boolean(path ...string) bool {
	switch v := c.get(path...).(type) {
	case bool:
		return v
	case string:
		return strings.EqualFold(v, "true") || v == "1" || strings.EqualFold(v, "yes")
	case int:
		return v != 0
	}
	return false
}

func (c *VCConfig) list(path ...string) []any {
	l, _ := c.get(path...).([]any)
	return l
}

// DSN builds a PostgreSQL connection string from the database section.
func (c *VCConfig) DSN() (string, error) {
	switch t := strings.ToLower(c.str("database", "db_type")); t {
	case "", "postgres", "postgresql", "pgsql":
	case "sqlite", "sqlite3":
		// PyHSS can run on SQLite: database names the file.
		return "file:" + c.str("database", "database") + "?mode=ro", nil
	case "mysql", "mariadb":
		return "", fmt.Errorf("%s databases are read through a PostgreSQL or SQLite copy (for example made with pgloader); pass its -dsn", t)
	default:
		return "", fmt.Errorf("database type %q is not supported; pass -dsn", t)
	}
	host := c.str("database", "server")
	if host == "" {
		host = "localhost"
	}
	port := c.str("database", "port")
	if port == "" {
		port = "5432"
	}
	u := url.URL{Scheme: "postgres", Host: net.JoinHostPort(host, port), Path: "/" + c.str("database", "database")}
	if user := c.str("database", "username"); user != "" {
		u.User = url.UserPassword(user, c.str("database", "password"))
	}
	u.RawQuery = "sslmode=prefer&application_name=hyperion-import"
	return u.String(), nil
}

// MCCMNC returns the configured home PLMN (MNC as written, then padded).
func (c *VCConfig) MCCMNC() (mcc, mnc string) {
	return c.str("hss", "MCC"), c.str("hss", "MNC")
}

// Plan derives the Hyperion member from the VectorCore configuration and
// the IMSIs in the database (which decide between a 2 and 3-digit MNC).
func (c *VCConfig) Plan(memberID, memberName string, imsis []string) (Plan, error) {
	mcc, mnc := c.MCCMNC()
	if len(mcc) != 3 || mnc == "" {
		return Plan{}, fmt.Errorf("hss.MCC and hss.MNC are required in the VectorCore configuration")
	}
	return BuildPlan(memberID, memberName, mcc, mnc, c.str("hss", "OriginRealm"), imsis, c)
}

// BuildPlan works out the PLMN and IMS domain; cfg may be nil.
func BuildPlan(memberID, memberName, mcc, mnc, realm string, imsis []string, cfg *VCConfig) (Plan, error) {
	n, err := strconv.Atoi(mnc)
	if err != nil || n < 0 || n > 999 {
		return Plan{}, fmt.Errorf("MNC %q is not numeric", mnc)
	}
	mnc3, mnc2 := fmt.Sprintf("%03d", n), fmt.Sprintf("%02d", n)
	home := mnc3
	if n < 100 {
		two, three := 0, 0
		for _, i := range imsis {
			if strings.HasPrefix(i, mcc+mnc3) {
				three++
			} else if strings.HasPrefix(i, mcc+mnc2) {
				two++
			}
		}
		if two >= three && (two > 0 || len(mnc) <= 2) {
			home = mnc2
		}
	}
	if realm == "" {
		realm = "epc.mnc" + mnc3 + ".mcc" + mcc + ".3gppnetwork.org"
	}
	p := Plan{MemberID: memberID, MemberName: memberName, MCC: mcc, MNC: home, Realm: realm,
		IMSDomain: "ims.mnc" + mnc3 + ".mcc" + mcc + ".3gppnetwork.org",
		Services:  model.Services{EPS: true, IMS: true, SMS: true, Roaming: true, NonEPC: true}}
	if cfg != nil {
		p.GSUP = cfg.boolean("gsup", "enabled")
		p.FiveG = cfg.boolean("5gc", "udm", "enabled")
		p.Services.Legacy, p.Services.FiveG = p.GSUP, p.FiveG
		p.NFInstanceID = cfg.str("5gc", "udm", "nf_instance_id")
		for _, s := range cfg.list("hss", "scscf_pool") {
			if v := fmt.Sprint(s); v != "" {
				p.SCSCFPool = append(p.SCSCFPool, v)
			}
		}
		for _, it := range cfg.list("roaming", "allowed_networks") {
			m, _ := it.(map[string]any)
			rmcc, rmnc := fmt.Sprint(m["mcc"]), fmt.Sprint(m["mnc"])
			if m != nil && rmcc != "" && rmnc != "" {
				p.RoamingRules = append(p.RoamingRules, model.RoamingRule{Name: "VectorCore allowed network " + rmcc + "-" + rmnc,
					MCC: rmcc, MNC: rmnc, Allow: true, Enabled: true})
			}
		}
	}
	return p, nil
}

func hostPort(host, port string, defPort string) string {
	if port == "" || port == "0" {
		port = defPort
	}
	return net.JoinHostPort(host, port)
}

// peers turns VectorCore Gx/Rx peer lists into Hyperion peer entries.
func (c *VCConfig) peers() []config.Peer {
	var out []config.Peer
	seen := map[string]bool{}
	for _, key := range []string{"gx_peers", "rx_peers", "ipv4_rx_peers", "ipv6_only_gx"} {
		for _, it := range c.list("pcrf", "ims_ipv6", key) {
			m, _ := it.(map[string]any)
			if m == nil {
				continue
			}
			host := ""
			for _, k := range []string{"host", "origin_host", "name", "peer"} {
				if v, ok := m[k]; ok {
					host = fmt.Sprint(v)
					break
				}
			}
			if host == "" || seen[host] {
				continue
			}
			seen[host] = true
			realm, _ := m["origin_realm"].(string)
			addr, _ := m["address"].(string)
			out = append(out, config.Peer{PeerConfig: diameter.PeerConfig{Host: host, Realm: realm, Address: addr, Transport: "tcp",
				Labels: map[string]string{"source": "vectorcore " + key}}})
		}
	}
	return out
}

// HyperionConfig renders a Hyperion configuration that keeps VectorCore's
// Diameter identity, listeners, GSUP, PCRF and UDM settings, so peers see
// the same HSS after the cutover.
func (c *VCConfig) HyperionConfig(plan Plan, siteID, masterKeyFile, dbPath, backupDir string) *config.Config {
	cfg := config.Default()
	cfg.Site = config.Site{ID: siteID, Name: siteID}
	d := &cfg.Diameter
	d.OriginHost, d.OriginRealm, d.ProductName = c.str("hss", "OriginHost"), c.str("hss", "OriginRealm"), "Hyperion HSS"
	bind := c.str("hss", "BindAddress")
	if bind == "" {
		bind = "0.0.0.0"
	}
	addr := hostPort(bind, c.str("hss", "BindPort"), "3868")
	d.Listen = []config.Listener{{Transport: "tcp", Address: addr}}
	if c.boolean("hss", "EnableSCTP") {
		d.Listen = append(d.Listen, config.Listener{Transport: "sctp", Address: addr})
	}
	if v := c.num("hss", "DiameterDSCP"); v > 0 && v < 64 {
		d.DSCP = int(v)
	}
	if v := c.num("hss", "DWRInterval"); v > 0 {
		d.WatchdogInterval = config.Duration{Duration: time.Duration(v) * time.Second}
	}
	d.Peers = c.peers()
	cfg.Database = config.Database{Driver: "sqlite", DSN: dbPath}
	cfg.Security.MasterKeyFile = masterKeyFile
	if c.boolean("api", "enabled") {
		cfg.HTTP.Listen = hostPort(c.str("api", "bind_address"), c.str("api", "bind_port"), "8080")
	}
	cfg.GSUP.Enabled = c.boolean("gsup", "enabled")
	if cfg.GSUP.Enabled {
		cfg.GSUP.Listen = hostPort(c.str("gsup", "bind_address"), c.str("gsup", "bind_port"), "4222")
	}
	if len(c.list("pcrf", "ims_ipv6", "gx_peers")) > 0 || c.get("pcrf", "pilot_gx_peer") != nil {
		cfg.PCRF.Enabled = true
	}
	for _, pfx := range c.list("pcrf", "ims_ipv6", "assigned_prefixes") {
		cfg.PCRF.IPv6Prefixes = append(cfg.PCRF.IPv6Prefixes, fmt.Sprint(pfx))
	}
	if th := strings.ToLower(c.str("pcrf", "tft_handling")); th != "" && !strings.Contains(th, "flip") {
		cfg.PCRF.UplinkFlowMode = "keep"
	}
	u := &cfg.FiveG.UDM
	u.Enabled = c.boolean("5gc", "udm", "enabled")
	sbiHost := c.str("5gc", "sbi", "bind_address")
	if sbiHost == "" {
		sbiHost = "0.0.0.0"
	}
	u.Listen = hostPort(sbiHost, c.str("5gc", "sbi", "bind_port"), "8000")
	u.APIRoot = "http://" + u.Listen
	if nrf := c.str("5gc", "udm", "nrf_address"); nrf != "" {
		if !strings.Contains(nrf, "://") {
			nrf = "http://" + nrf
		}
		u.NRF = nrf
	}
	u.NFInstanceID = plan.NFInstanceID
	if v := c.get("eir", "no_match_response"); v != nil {
		cfg.EIR.UnknownStatus = EIRStatus(c.num("eir", "no_match_response"))
	}
	cfg.Federation.AllowExternalRoaming = c.boolean("roaming", "allow_undefined_networks")
	cfg.Backup.Directory = backupDir
	cfg.Log = config.Log{Level: "info", Format: "json"}
	return cfg
}

// RenderConfig writes a configuration as commented YAML.
func RenderConfig(cfg *config.Config, header string) ([]byte, error) {
	b, err := yaml.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	var sb strings.Builder
	for _, l := range strings.Split(strings.TrimSpace(header), "\n") {
		sb.WriteString("# " + l + "\n")
	}
	sb.WriteString("\n")
	sb.Write(b)
	return []byte(sb.String()), nil
}
