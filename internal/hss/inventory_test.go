package hss

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"lodestarnetworks.co.uk/hyperion/internal/backup"
	d "lodestarnetworks.co.uk/hyperion/internal/diameter"
)

func TestSIMInventoryAndDeviceDatabase(t *testing.T) {
	s := startHSS(t)
	ctx := context.Background()
	cl := login(t, s)
	const imsi = "999700000000111"

	// SIM inventory: keys arrive with the cards, not with provisioning.
	csv := "iccid,imsi,ki,opc,amf,pin1,adm1,vendor,batch\n" +
		"8944000000000001111," + imsi + "," + hex.EncodeToString(testK) + "," + hex.EncodeToString(testOPc) + ",8000,1234,87654321,Lodestar SIMs,B1\n" +
		"8944000000000001112,999700000000112,zz,00,8000,,,,\n"
	var res struct {
		Imported int      `json:"imported"`
		Problems []string `json:"problems"`
	}
	if err := json.Unmarshal(apiDo(t, cl, s, http.MethodPost, "/api/v1/sims/import?member=lodestar", strings.NewReader(csv), 200), &res); err != nil {
		t.Fatal(err)
	}
	if res.Imported != 1 || len(res.Problems) != 1 || !strings.Contains(res.Problems[0], "line 3") {
		t.Fatalf("import = %+v", res)
	}
	var sims struct {
		Items []struct {
			IMSI     string `json:"imsi"`
			ICCID    string `json:"iccid"`
			Assigned bool   `json:"assigned"`
		} `json:"items"`
	}
	getJSON(t, cl, s, "/api/v1/sims?member=lodestar", &sims)
	if len(sims.Items) != 1 || sims.Items[0].ICCID != "8944000000000001111" || sims.Items[0].Assigned {
		t.Fatalf("inventory = %+v", sims.Items)
	}
	if body := apiDo(t, cl, s, http.MethodGet, "/api/v1/sims", nil, 200); bytes.Contains(body, []byte(hex.EncodeToString(testK))) {
		t.Fatal("inventory listing exposes keys")
	}
	// Provisioning without keys picks up the card.
	sub := map[string]any{"imsi": imsi, "member_id": "lodestar", "msisdn": "447700900111",
		"eps": map[string]any{"enabled": true, "apns": []string{"lodestar-internet"}}}
	b, _ := json.Marshal(sub)
	apiDo(t, cl, s, http.MethodPost, "/api/v1/subscribers", bytes.NewReader(b), 201)
	got, _ := s.Core.Store.Subscriber(ctx, imsi)
	if !got.Auth.KeySet || got.ICCID != "8944000000000001111" {
		t.Fatalf("subscriber auth = %+v iccid %q", got.Auth, got.ICCID)
	}
	sec, _ := s.Core.Store.GetSecrets(ctx, imsi)
	if sec.SIM["adm1"] != "87654321" || sec.SIM["pin1"] != "1234" {
		t.Fatal("card secrets were not kept with the keys")
	}
	mme := newElement(t, s, "mme01.epc.mnc070.mcc999.3gppnetwork.org", lodestarRealm, map[d.AppSpec][]uint32{{ID: d.AppS6a, Vendor: 10415}: {d.CmdCancelLocation}})
	aia := mme.send(t, d.AppS6a, d.CmdAuthenticationInfo, lodestarRealm, d.UserName.Str(imsi), plmnAVP("999", "70"),
		d.RequestedEUTRANAuthInfo.Group(d.NumberOfRequestedVectors.U32(1)))
	v := aia.Path(d.AuthenticationInfo, d.EUTRANVector)
	if v == nil {
		t.Fatalf("AIA result %d", result(aia))
	}
	usimCheck(t, v.Child(d.RAND).Bytes(), v.Child(d.AUTN).Bytes(), v.Child(d.XRES).Bytes(), true)
	apiDo(t, cl, s, http.MethodDelete, "/api/v1/sims/"+imsi, nil, 409)

	// Device database and IMSI/IMEI sightings.
	var tacRes struct{ Imported int }
	_ = json.Unmarshal(apiDo(t, cl, s, http.MethodPost, "/api/v1/tac/import", strings.NewReader("tac,make,model\n00101004,Hyperion,Test Phone\n1234,bad,row\n"), 200), &tacRes)
	if tacRes.Imported != 1 {
		t.Fatalf("TAC import = %+v", tacRes)
	}
	var dev struct{ Make, Model string }
	getJSON(t, cl, s, "/api/v1/tac/001010040000026", &dev)
	if dev.Make != "Hyperion" || dev.Model != "Test Phone" {
		t.Fatalf("TAC lookup = %+v", dev)
	}
	eir := newElement(t, s, "eir-client.epc.mnc070.mcc999.3gppnetwork.org", lodestarRealm, map[d.AppSpec][]uint32{{ID: d.AppS13, Vendor: 10415}: {d.CmdMEIdentityCheck}})
	eir.send(t, d.AppS13, d.CmdMEIdentityCheck, lodestarRealm, d.UserName.Str(imsi), d.TerminalInformation.Group(d.IMEI.Str("00101004000002"), d.SoftwareVersion.Str("04")))
	var hist struct {
		Items []struct {
			IMEI, SV, Source, Status, Make string
		} `json:"items"`
	}
	getJSON(t, cl, s, "/api/v1/subscribers/"+imsi+"/imei-history", &hist)
	if len(hist.Items) != 1 || hist.Items[0].IMEI != "00101004000002" || hist.Items[0].Source != "s13" || hist.Items[0].Make != "Hyperion" || hist.Items[0].SV != "04" {
		t.Fatalf("IMEI history = %+v", hist.Items)
	}
	var who struct {
		Items []struct{ IMSI string } `json:"items"`
	}
	getJSON(t, cl, s, "/api/v1/equipment/sightings?imei=001010040000026", &who)
	if len(who.Items) != 1 || who.Items[0].IMSI != imsi {
		t.Fatalf("sightings = %+v", who.Items)
	}

	// Both travel in backups.
	var buf bytes.Buffer
	if _, err := s.WriteBackup(ctx, &buf); err != nil {
		t.Fatal(err)
	}
	key, _ := s.BackupKey()
	r, err := backup.Open(&buf, key)
	if err != nil {
		t.Fatal(err)
	}
	sum, err := backup.Restore(ctx, nil, r, backup.RestoreOptions{})
	if err != nil || sum.Counts["tac"] != 1 || sum.Counts["imei"] != 1 || sum.Counts["sim"] != 1 {
		t.Fatalf("backup counts = %v, %v", sum.Counts, err)
	}
}
