// Package vctest builds a synthetic VectorCore database (the live schema's
// tables and columns) for importer tests.
package vctest

import (
	"database/sql"
	"encoding/hex"
	"strings"
)

const schema = `
CREATE TABLE algorithm_profile (algorithm_profile_id INTEGER PRIMARY KEY, profile_name TEXT, c1 TEXT, c2 TEXT, c3 TEXT, c4 TEXT, c5 TEXT, r1 INTEGER, r2 INTEGER, r3 INTEGER, r4 INTEGER, r5 INTEGER, last_modified TEXT);
CREATE TABLE apn (apn_id INTEGER PRIMARY KEY, apn TEXT, ip_version INTEGER, pgw_address TEXT, sgw_address TEXT, charging_characteristics TEXT, apn_ambr_dl INTEGER, apn_ambr_ul INTEGER, qci INTEGER, arp_priority INTEGER, arp_preemption_capability BOOLEAN, arp_preemption_vulnerability BOOLEAN, charging_rule_list TEXT, nbiot BOOLEAN, nidd_scef_id TEXT, nidd_scef_realm TEXT, nidd_mechanism INTEGER, nidd_rds INTEGER, nidd_preferred_data_mode INTEGER, last_modified TEXT);
CREATE TABLE auc (auc_id INTEGER PRIMARY KEY, ki TEXT, opc TEXT, amf TEXT, sqn INTEGER, iccid TEXT, imsi TEXT, algorithm_profile_id INTEGER, batch_name TEXT, sim_vendor TEXT, esim BOOLEAN, lpa TEXT, pin1 TEXT, pin2 TEXT, puk1 TEXT, puk2 TEXT, kid TEXT, psk TEXT, des TEXT, adm1 TEXT, algo TEXT, misc1 TEXT, misc2 TEXT, misc3 TEXT, misc4 TEXT, last_modified TEXT);
CREATE TABLE charging_rule (charging_rule_id INTEGER PRIMARY KEY, rule_name TEXT, qci INTEGER, arp_priority INTEGER, arp_preemption_capability BOOLEAN, arp_preemption_vulnerability BOOLEAN, mbr_dl INTEGER, mbr_ul INTEGER, gbr_dl INTEGER, gbr_ul INTEGER, tft_group_id INTEGER, precedence INTEGER, rating_group INTEGER, last_modified TEXT);
CREATE TABLE eir (eir_id INTEGER PRIMARY KEY, imei TEXT, imsi TEXT, regex_mode INTEGER, match_response_code INTEGER, last_modified TEXT);
CREATE TABLE eir_history (imsi_imei_history_id INTEGER PRIMARY KEY, imsi TEXT, imei TEXT, match_response_code INTEGER, imsi_imei_timestamp TEXT, make TEXT, model TEXT, last_modified TEXT);
CREATE TABLE ifc_profile (ifc_profile_id INTEGER PRIMARY KEY, name TEXT, xml_data TEXT, last_modified TEXT);
CREATE TABLE ims_subscriber (ims_subscriber_id INTEGER PRIMARY KEY, msisdn TEXT, msisdn_list TEXT, imsi TEXT, ifc_profile_id INTEGER, pcscf TEXT, pcscf_realm TEXT, pcscf_active_session TEXT, pcscf_timestamp TEXT, pcscf_peer TEXT, xcap_profile TEXT, sh_profile TEXT, scscf TEXT, scscf_timestamp TEXT, scscf_realm TEXT, scscf_peer TEXT, sh_template_path TEXT, last_modified TEXT);
CREATE TABLE message_waiting_data (id INTEGER PRIMARY KEY, imsi TEXT, sc_address TEXT, sc_origin_host TEXT, sc_origin_realm TEXT, sm_rp_mti INTEGER, mwd_status_flags INTEGER, created_at TEXT, last_modified TEXT);
CREATE TABLE operation_log (id INTEGER PRIMARY KEY, item_id INTEGER, operation_id TEXT, operation TEXT, changes TEXT, last_modified TEXT, timestamp TEXT, table_name TEXT);
CREATE TABLE roaming_rules (roaming_rule_id INTEGER PRIMARY KEY, name TEXT, mcc TEXT, mnc TEXT, allow BOOLEAN, enabled BOOLEAN, last_modified TEXT);
CREATE TABLE serving_apn (serving_apn_id INTEGER PRIMARY KEY, subscriber_id INTEGER, apn INTEGER, apn_name TEXT, pcrf_session_id TEXT, subscriber_routing TEXT, ip_version INTEGER, ue_ip TEXT, serving_pgw TEXT, serving_pgw_timestamp TEXT, serving_pgw_realm TEXT, serving_pgw_peer TEXT, last_modified TEXT);
CREATE TABLE serving_pdu_session (id INTEGER PRIMARY KEY, imsi TEXT, pdu_session_id INTEGER, smf_instance_id TEXT, smf_address TEXT, smf_set_id TEXT, dnn TEXT, snssai TEXT, plmn_id TEXT, timestamp TEXT);
CREATE TABLE subscriber (subscriber_id INTEGER PRIMARY KEY, imsi TEXT, enabled BOOLEAN, auc_id INTEGER, default_apn INTEGER, apn_list TEXT, msisdn TEXT, ue_ambr_dl INTEGER, ue_ambr_ul INTEGER, nam INTEGER, access_restriction_data INTEGER, roaming_enabled BOOLEAN, subscribed_rau_tau_timer INTEGER, serving_mme TEXT, serving_mme_timestamp TEXT, serving_mme_realm TEXT, serving_mme_peer TEXT, mme_number_for_mt_sms TEXT, mme_registered_for_sms BOOLEAN, sms_register_request INTEGER, sms_registration_timestamp TEXT, serving_msc TEXT, serving_msc_timestamp TEXT, serving_vlr TEXT, serving_vlr_timestamp TEXT, serving_sgsn TEXT, serving_sgsn_timestamp TEXT, last_seen_eci TEXT, last_seen_enodeb_id TEXT, last_seen_cell_id TEXT, last_seen_tac TEXT, last_seen_mcc TEXT, last_seen_mnc TEXT, last_location_update_timestamp TEXT, last_modified TEXT, nssai TEXT, serving_amf TEXT, serving_amf_timestamp TEXT, serving_amf_instance_id TEXT);
CREATE TABLE subscriber_attributes (subscriber_attributes_id INTEGER PRIMARY KEY, subscriber_id INTEGER, key TEXT, value TEXT, last_modified TEXT);
CREATE TABLE subscriber_routing (subscriber_routing_id INTEGER PRIMARY KEY, subscriber_id INTEGER, apn_id INTEGER, ip_version INTEGER, ip_address TEXT, last_modified TEXT);
CREATE TABLE tac (tac_id INTEGER PRIMARY KEY, tac TEXT, make TEXT, model TEXT, last_modified TEXT);
CREATE TABLE tft (tft_id INTEGER PRIMARY KEY, tft_group_id INTEGER, tft_string TEXT, direction INTEGER, last_modified TEXT);
`

// Template is a VectorCore-style iFC template.
const Template = `<!--VectorCore iFC Template. Variables: {imsi} {msisdn} {mnc} {mcc}-->
<PublicIdentity><Identity>sip:+{msisdn}@ims.mnc{mnc}.mcc{mcc}.3gppnetwork.org</Identity><Extension><IdentityType>0</IdentityType><Extension><AliasIdentityGroupID>1</AliasIdentityGroupID></Extension></Extension></PublicIdentity>
<PublicIdentity><Identity>tel:+{msisdn}</Identity></PublicIdentity>
<PublicIdentity><BarringIndication>1</BarringIndication><Identity>sip:{imsi}@ims.mnc{mnc}.mcc{mcc}.3gppnetwork.org</Identity></PublicIdentity>
<InitialFilterCriteria><Priority>10</Priority><TriggerPoint><ConditionTypeCNF>0</ConditionTypeCNF><SPT><ConditionNegated>0</ConditionNegated><Group>0</Group><Method>INVITE</Method></SPT></TriggerPoint><ApplicationServer><ServerName>sip:tas.ims.mnc{mnc}.mcc{mcc}.3gppnetwork.org</ServerName><DefaultHandling>0</DefaultHandling></ApplicationServer><ProfilePartIndicator>0</ProfilePartIndicator></InitialFilterCriteria>`

// IMSIs used by the fixture.
const (
	IMSIActive    = "999770000000017"
	IMSIDisabled  = "999770000000018"
	IMSISpare     = "999770000000099"
	ImportedSQN   = 11328 // SEQ 354, IND 0: as VectorCore stores it
	OtherKeyHex   = "00112233445566778899aabbccddeeff"
	OtherOPcHex   = "ffeeddccbbaa99887766554433221100"
	MSISDNActive  = "447700900017"
	MSISDNExtra   = "447700900917"
	MSISDNStopped = "447700900018"
)

// Create builds the schema and rows. k and opc are the keys of IMSIActive.
func Create(db *sql.DB, k, opc []byte) error {
	for _, stmt := range strings.Split(schema, ";") {
		if strings.TrimSpace(stmt) == "" {
			continue
		}
		if _, err := db.Exec(stmt); err != nil {
			return err
		}
	}
	rows := []struct {
		q    string
		args []any
	}{
		{"INSERT INTO apn (apn_id, apn, ip_version, charging_characteristics, apn_ambr_dl, apn_ambr_ul, qci, arp_priority, arp_preemption_capability, arp_preemption_vulnerability, charging_rule_list, nbiot) VALUES (1,'internet',2,'0800',1000000000,1000000000,9,4,0,0,'',0)", nil},
		{"INSERT INTO apn (apn_id, apn, ip_version, charging_characteristics, apn_ambr_dl, apn_ambr_ul, qci, arp_priority, arp_preemption_capability, arp_preemption_vulnerability, charging_rule_list, nbiot) VALUES (2,'ims',0,'0800',3850000,1530000,5,1,0,0,'1',0)", nil},
		{"INSERT INTO charging_rule VALUES (1,'voice',1,2,1,0,128000,128000,128000,128000,7,100,0,'')", nil},
		{"INSERT INTO tft VALUES (1,7,'permit out 17 from any to assigned',1,''),(2,7,'permit out 17 from assigned to any',2,'')", nil},
		{"INSERT INTO auc (auc_id, ki, opc, amf, sqn, iccid, imsi, batch_name, sim_vendor, esim, lpa, pin1, adm1, algo) VALUES (1,?,?,'8000',?,'8999900000000000170','" + IMSIActive + "','pilot','Test SIMs',1,'LPA:1$smdp.example$ACT','1234','87654321','3')",
			[]any{hex.EncodeToString(k), hex.EncodeToString(opc), ImportedSQN}},
		{"INSERT INTO auc (auc_id, ki, opc, amf, sqn, iccid, imsi, esim, algo) VALUES (2,?,?,'8000',0,'8999900000000000188','" + IMSIDisabled + "',0,'3')", []any{OtherKeyHex, OtherOPcHex}},
		{"INSERT INTO auc (auc_id, ki, opc, amf, sqn, iccid, imsi, esim, algo) VALUES (3,?,?,'8000',31,'8999900000000000998','" + IMSISpare + "',0,'3')", []any{OtherOPcHex, OtherKeyHex}},
		{"INSERT INTO subscriber (subscriber_id, imsi, enabled, auc_id, default_apn, apn_list, msisdn, ue_ambr_dl, ue_ambr_ul, nam, access_restriction_data, roaming_enabled, subscribed_rau_tau_timer, serving_mme, serving_mme_timestamp, serving_mme_realm, last_seen_eci, last_seen_tac, last_seen_mcc, last_seen_mnc, last_location_update_timestamp) VALUES (1,'" + IMSIActive + "',1,1,1,'2,1','" + MSISDNActive + "',1000000000,1000000000,0,0,1,300,'mme01.epc.mnc077.mcc999.3gppnetwork.org','2026-11-30 10:00:00+00:00','epc.mnc077.mcc999.3gppnetwork.org','0000101','0001','999','77','2026-11-30 10:00:00+00:00')", nil},
		{"INSERT INTO subscriber (subscriber_id, imsi, enabled, auc_id, default_apn, apn_list, msisdn, ue_ambr_dl, ue_ambr_ul, nam, roaming_enabled, subscribed_rau_tau_timer) VALUES (2,'" + IMSIDisabled + "',0,2,1,'1','" + MSISDNStopped + "',500000000,500000000,2,0,600)", nil},
		{"INSERT INTO subscriber_attributes VALUES (1,1,'billing_ref','TEST-0017','')", nil},
		{"INSERT INTO subscriber_routing VALUES (1,1,1,0,'198.51.100.17','')", nil},
		{"INSERT INTO ifc_profile VALUES (1,'lodestar',?,''),(2,'unused','<PublicIdentity><Identity>sip:{imsi}@x</Identity></PublicIdentity>','')", []any{Template}},
		{"INSERT INTO serving_apn (serving_apn_id, subscriber_id, apn, apn_name, pcrf_session_id, ip_version, ue_ip, serving_pgw, serving_pgw_timestamp, serving_pgw_realm) VALUES (1,1,2,'ims','pgw01.epc.mnc077.mcc999.3gppnetwork.org;4711;99','0','203.0.113.17','192.0.2.9:39389','2026-11-30 10:00:00+00:00','epc.mnc077.mcc999.3gppnetwork.org')", nil},
		{"INSERT INTO ims_subscriber (ims_subscriber_id, msisdn, msisdn_list, imsi, ifc_profile_id, scscf, scscf_realm, scscf_timestamp) VALUES (1,'" + MSISDNActive + "','" + MSISDNActive + "," + MSISDNExtra + "','" + IMSIActive + "',1,'sip:scscf.ims.mnc077.mcc999.3gppnetwork.org:6060','ims.mnc077.mcc999.3gppnetwork.org','2026-11-30 10:00:01+00:00')", nil},
		{"INSERT INTO eir VALUES (1,'35000000.*','',1,1,''),(2,'490154203237518','',0,2,'')", nil},
		{"INSERT INTO eir_history VALUES (1,'" + IMSIActive + "','001010040000026',0,'2026-11-29 08:00:00+00:00','','',''),(2,'" + IMSIActive + "','350000001234567',1,'2026-11-30 08:00:00+00:00','','','')", nil},
		{"INSERT INTO tac VALUES (1,'00101004','Hyperion','Test Phone',''),(2,'00100100','MITSUBISHI','G410',''),(3,'bad','x','y','')", nil},
		{"INSERT INTO roaming_rules VALUES (1,'Block 23415','234','15',0,1,'')", nil},
		{"INSERT INTO operation_log VALUES (1,1,'op-1','create','{\"ki\":\"secret\"}','','2026-11-01 09:00:00+00:00','auc'),(2,1,'op-2','create','{}','','2026-11-01 09:00:01+00:00','subscriber')", nil},
	}
	for _, r := range rows {
		if _, err := db.Exec(r.q, r.args...); err != nil {
			return err
		}
	}
	return nil
}

// Config is a VectorCore hss.yaml shaped like the live one, with test values.
const Config = `hss:
  OriginHost: hss01.epc.mnc077.mcc999.3gppnetwork.org
  OriginRealm: epc.mnc077.mcc999.3gppnetwork.org
  BindAddress: 192.0.2.2
  BindPort: 3868
  EnableSCTP: true
  DiameterDSCP: 26
  DWRInterval: 20
  CancelLocationRequest_Enabled: true
  MCC: "999"
  MNC: "77"
  scscf_pool:
  - sip:scscf.ims.mnc077.mcc999.3gppnetwork.org:6060
  cx_server_peers:
    scscf.localdomain:
    - scscf.ims.mnc077.mcc999.3gppnetwork.org
  cx_pending_seconds: 30
database:
  auto_migrate: true
  db_type: postgresql
  server: localhost
  port: 5432
  username: vectorcore
  password: not-a-real-password
  database: hss
eir:
  no_match_response: 0
  imsi_imei_logging: true
  tac_db_enabled: true
gsup:
  enabled: true
  bind_address: 192.0.2.2
  bind_port: 4222
pcrf:
  ims_ipv6:
    rollout: all
    assigned_prefixes:
    - 2001:db8:45::/48
    gx_peers:
    - host: pgw01.epc.mnc077.mcc999.3gppnetwork.org
      origin_realm: epc.mnc077.mcc999.3gppnetwork.org
      address: 192.0.2.10:3868
    rx_peers:
    - host: pcscf.ims.mnc077.mcc999.3gppnetwork.org
      origin_realm: ims.mnc077.mcc999.3gppnetwork.org
      address: 192.0.2.20:3868
  tft_handling: flip-permit-in
5gc:
  sbi:
    bind_address: 192.0.2.2
    bind_port: 7777
  udm:
    enabled: true
    nrf_address: 192.0.2.30:7777
    nf_instance_id: 6f0a1b2c-0000-4000-8000-0000000000aa
    suci_decryption_keys: []
api:
  enabled: true
  bind_address: 127.0.0.1
  bind_port: 8081
  auth_enabled: true
  api_keys:
  - not-a-real-key
roaming:
  allow_undefined_networks: false
  allowed_networks:
  - mcc: "234"
    mnc: "30"
`
