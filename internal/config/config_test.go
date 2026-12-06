package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReferenceConfigsLoad(t *testing.T) {
	for _, f := range []string{"../../config.example.yaml", "../../deploy/dev/hss-dev.yaml", "../../deploy/systemd/hss.yaml"} {
		c, err := Load(f)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if c.Diameter.OriginHost == "" || len(c.Diameter.Listen) == 0 {
			t.Fatalf("%s: incomplete config", f)
		}
	}
	c, _ := Load("../../config.example.yaml")
	if len(c.Diameter.Peers) != 2 || c.Diameter.Peers[1].Members[0] != "valley-mobile" || c.Auth.IndCount != 8 {
		t.Fatalf("peers/auth not parsed: %+v", c.Diameter.Peers)
	}
}

func TestEmptyConfiguredMasterKeyFails(t *testing.T) {
	c := Default()
	c.Security.MasterKeyFile = filepath.Join(t.TempDir(), "master.key")
	if err := os.WriteFile(c.Security.MasterKeyFile, []byte("\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.MasterKeyBytes(); err == nil {
		t.Fatal("an empty configured master key must not trigger SQLite's lab key generation")
	}
}

func TestExampleConfigs(t *testing.T) {
	for _, f := range []string{"../../config.example.yaml", "../../deploy/dev/hss-dev.yaml"} {
		c, err := Load(f)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if c.Backup.Directory == "" || c.PCRF.RARTimeout.Duration == 0 {
			t.Fatalf("%s: defaults missing", f)
		}
	}
}
