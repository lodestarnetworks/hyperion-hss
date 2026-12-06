# Hyperion HSS

A multi-tenant 3GPP **Home Subscriber Server** written in Go, built for the
[Community Networks Federation](https://lodestarnetworks.co.uk/cnf/): one shared
HSS serving many independent mobile networks while keeping every member's PLMN
identity, numbering, subscribers and customer relationships separate.

[Install the HSS as an automatically starting Linux service](docs/CONFIGURATION.md) or [try the temporary one-SIM lab](docs/LAB.md).

- **One static binary** (no CGO), embedded web console, SQLite built in,
  PostgreSQL / CockroachDB / YugabyteDB for shared deployments.
- **Every generation from one subscriber record**: eleven Diameter
  applications for 4G and IMS, Osmocom **GSUP** for 2G/3G circuit and packet
  service with **USSD and SMS routing**, and a **5G UDM with a built-in AUSF
  and 5G-EIR** (HTTP/2) registered with the NRF.
- **Built-in PCRF** (Gx and Rx) for VoLTE and video dedicated bearers,
  emergency sessions, predefined charging rules and **fair usage allowances**
  that throttle or block once used up.
- **Activity timeline, signed webhooks and a live event stream** for every
  authentication, attach, registration, device change, data session, SMS and
  USSD request.
- **SIMs that work on first use**: inventory cards provision themselves with
  a member template and the next free number.
- **Migration from VectorCore, PyHSS, osmo-hlr and Open5GS** with keys and
  sequence numbers intact. See [how Hyperion compares](docs/COMPARISON.md).
- **Encrypted backups, operation history with rollback, and a VectorCore
  importer** that moves every SIM key, OPc and SQN across and proves the keys
  match without revealing them.
- **MILENAGE, TUAK and XOR** verified against the official 3GPP test vectors.
- **Active-active multi-site replication** with conflict-free authentication.
- **Federation policy engine**: member separation, service permissions, and
  roaming only under explicit, validated agreements.
- **Cloud-native**: health and readiness probes, Prometheus metrics, graceful
  Diameter drain (DPR), Helm chart, distroless non-root image.

---

## Standards coverage

| Interface / function | Specification | Implemented | Verified by |
|---|---|---|---|
| Diameter base | RFC 6733, RFC 3539, RFC 7683 | CER/CEA, DWR/DWA watchdog, DPR/DPA, initiator + responder, realm routing with failover (T flag), duplicate detection, loop detection, DOIC overload reports, TCP / SCTP (PPID 46) / TLS | integration tests, interop with go-diameter |
| **S6a/S6d** (MME/SGSN) | TS 29.272 | AIR (E-UTRAN and UTRAN vectors, re-synchronisation), ULR (full Subscription-Data, APN configurations, GPRS-Subscription-Data, ODB, access restrictions, RAT checks), PUR, NOR; HSS-initiated **CLR, IDR, DSR, RSR**, IDR for **P-CSCF restoration** (TS 23.380) | go-diameter decodes AIA/ULA; USIM-side vector checks |
| **S13** (EIR) | TS 29.272 | ECR/ECA with member and federation lists by IMEI and TAC | integration test |
| **Cx/Dx** (I/S-CSCF) | TS 29.228, 29.229 | UAR, MAR (Digest-AKAv1-MD5, Digest-AKAv2-SHA-256, SIP Digest), SAR (all assignment types, SAR-Flags P-CSCF restoration), LIR; HSS-initiated **RTR, PPR**; IMS subscription XML with implicit registration sets and iFCs; **wildcarded IMPUs and PSIs** (TS 23.003 §13.5) with Wildcarded-Public-Identity; PSIs routed straight to their hosting AS | integration test |
| **Sh** (application servers) | TS 29.328, 29.329 | UDR (17 data references incl. repository data, IMS user state, S-CSCF, iFCs, location, T-ADS, STN-SR, IMSI/IMPI/IMEISV, **PSI activation, DSAI**), PUR for repository data, PSI activation and DSAI, SNR; HSS-initiated **PNR** | integration test |
| **SWx** (3GPP AAA, Wi-Fi calling) | TS 29.273 | MAR (EAP-AKA, EAP-AKA′ with CK′/IK′), SAR (registration, deregistration, user data, PGW update) with Non-3GPP-User-Data; HSS-initiated PPR for P-CSCF restoration | integration test |
| **Zh** (GBA BSF) | TS 29.109 | MAR with GUSS | integration test |
| **S6c** (SMS) | TS 29.338 | SRR (MME/SGSN serving node), RDR, message-waiting data; HSS-initiated **ALR** | integration test |
| **SLh** (GMLC) | TS 29.173 | RIR | integration test |
| **Gx** (PCEF/PGW) | TS 29.212 | CCR-I/U/T, default bearer QoS and APN-AMBR, predefined charging rules with TFTs, Charging-Rule-Report handling, **usage monitoring** (session level) for fair usage allowances; HSS-initiated **RAR** installing and removing dynamic rules, throttling, restoring and releasing sessions | integration test with a simulated PGW |
| **Rx** (P-CSCF) | TS 29.214 | AAR/STR with media components to QCI 1 voice and QCI 2 video GBR rules, uplink filter rewriting for Gx, IPv4 and IPv6 binding; **ASR** on bearer release, **RAR** on loss of bearer; emergency (sos) sessions for unknown UEs | integration test with a simulated PGW and P-CSCF |
| **GSUP** (OsmoMSC, OsmoSGSN) | Osmocom GSUP over IPA | SendAuthInfo (quintuplets with c2/c3 triplets, AUTS resync), UpdateLocation with InsertSubscriberData (MSISDN, PDP contexts), PurgeMS, Check-IMEI, HLR-initiated LocationCancel on VLR change and withdrawal; **USSD** (Process-SS with GSM 04.80 components) to built-in answers, external USSD entities and HTTP applications with menus; **SMS** (MO/MT-forwardSM, READY-FOR-SM) between MSCs and SMSCs with message waiting data; routing by Destination Name for **inter-MSC handover** (E interface) with E Routing Error; keepalives, source and IPA-name allow-lists | Wireshark GSUP and GSM MAP dissectors; integration test with simulated MSCs, an SGSN, an SMSC, a USSD entity and a USSD web app |
| **Nudm** (5G UDM) | TS 29.503, 29.510 | UEAU generate-auth-data (5G-AKA, EAP-AKA′, SUCI, resync) and auth-events; SDM am-data, nssai, smf-select-data, sm-data, UE context in SMF, SMS data, subscriptions with change notifications; UECM AMF and SMF registrations with deregistration notifications; NRF register, heartbeat, deregister with SUPI and GPSI ranges per member; h2c or TLS | UE-side 5G-AKA and EAP-AKA′ checks; integration test with simulated AUSF, AMF, SMF and NRF |
| **Nausf** (5G AUSF) | TS 29.509, TS 33.501 | UE authentication with 5G-AKA: HXRES*, RES* confirmation, KSEAF; federation roaming checks on the serving network; registered with the NRF as its own NF | UE-side KSEAF and HXRES* checks |
| **N5g-eir** (5G-EIR) | TS 29.511 | Equipment status by PEI (IMEI or IMEISV) with the same lists, TAC rules and history as S13 and GSUP | integration test |
| MILENAGE | TS 35.205/35.206 | f1–f5* | TS 35.207 test set 1 |
| TUAK | TS 35.231 | 128/256-bit K, all output lengths, Keccak iterations | TS 35.232 test sets 1, 2 and 6 |
| XOR test algorithm | TS 34.108 §8.1.2 | f1–f5*, c2/c3 | unit test |
| Key derivation | TS 33.220, 33.401, 33.402, 33.501 | KASME, CK′/IK′, KAUSF, RES*/XRES*, HXRES*, KSEAF | cross-checked with an independent implementation |
| SQN management | TS 33.102 Annex C | SEQ‖IND arrays, per-site and per-serving-node IND, AUTS verification | unit + integration tests |
| SUCI de-concealment | TS 33.501 Annex C | ECIES profile A (X25519) and B (P-256, compressed) | round-trip tests; Annex C.4 profile A key pair |

### Not implemented yet

Being explicit, so nobody deploys against an assumption:

- **MAP over SIGTRAN** (Gr, C, D): no SS7 stack. 2G/3G circuit and packet service works through GSUP (OsmoMSC, OsmoSGSN) and S6d.
- 5G Nhss/Nudr towards other NFs, a PCF, OAuth2 on the SBI, and EAP-AKA′ in the built-in AUSF (Nudm serves EAP-AKA′ vectors to external AUSFs).
- S6t/S6m (SCEF monitoring events), Sp, Dh/SLF, CAMEL, LCS privacy profiles, CSG and MDT data.
- COMP128 2G SIM algorithms (USIM-derived GERAN vectors via c2/c3 are supported) and Osmocom mslookup.
- MySQL as a migration source: PyHSS imports from PostgreSQL or SQLite.
- Unknown AVPs with the M bit are tolerated rather than rejected, which favours interoperability over strict RFC 6733 §4.1.

---

## Community Networks Federation model

| CNF requirement | How the HSS enforces it |
|---|---|
| Members keep their own PLMN identity | A PLMN belongs to exactly one member (unique key). IMSIs must start with one of the member's PLMNs. |
| Member separation | Subscribers, APN and IMS profiles, numbers and IMS identities are scoped to one member. Operator accounts and API keys can be scoped to a member, and Diameter peers can be scoped to members (`members:` in peer config): a scoped peer gets *user unknown* for anyone else's subscriber and may only claim its own PLMNs as serving network. |
| Explicit service permissions | Each member is permitted LTE data, 2G/3G, IMS voice, SMS, Wi-Fi (non-3GPP), roaming, LCS, GBA and 5G interworking individually. Requests for unpermitted services are refused with the 3GPP error for that interface. |
| Roaming only for permitted federation subscribers, after validation | Agreements are directional (home → visited) and move **proposed → testing → active**. During *testing* only subscribers flagged as test SIMs may roam. Only the federation operator can promote an agreement. PLMNs outside the federation are refused unless `allow_external_roaming` is set. |
| Local breakout | An agreement with `local_breakout` sends `VPLMN-Dynamic-Address-Allowed = ALLOWED` so the visited member's gateway can serve internet traffic locally. |
| Numbering assigned to the correct member and service | Members hold number ranges tagged by service; MSISDNs and `tel:` IMPUs must fall inside them. The Numbering page shows utilisation per range. |
| National resilience, coordinated data, tested recovery | Active-active multi-site replication (below), `Reset` (RSR) towards MMEs after a restore, and documented recovery drill. |

---

## Multi-site replication

Every site serves traffic. Each write is versioned with a hybrid logical clock
and recorded in a change journal; sites pull each other's journals over HTTPS
and converge with last-writer-wins. A new site, or one whose watermark has
fallen behind the journal retention, bootstraps from a full snapshot.

Authentication needs special care: two sites issuing the same sequence number
to one USIM would cause synchronisation failures. Each site therefore takes
its own slice of the USIM's SQN array (`auth.ind_base` / `ind_count`, TS 33.102
Annex C), and the SEQ counter replicates with max-merge. Sites can
authenticate the same subscriber concurrently, even while partitioned.

```yaml
# London                                 # Manchester
site: { id: lon-1 }                      site: { id: man-1 }
auth: { ind_base: 0, ind_count: 8 }      auth: { ind_base: 8, ind_count: 8 }
replication:                             replication:
  enabled: true                            enabled: true
  token: <shared secret>                   token: <shared secret>
  peers: [{ id: man-1, url: https://hss.man.example }]   peers: [{ id: lon-1, url: https://hss.lon.example }]
security: { master_key: <same key on every site> }
```

The scenario below was run against two real processes during development:
bootstrap of an empty site, the same subscriber authenticated at both sites,
provisioning at one site visible at the other, one site killed while the other
keeps authenticating and accepting edits, then recovery and catch-up.

With a shared PostgreSQL-compatible database (CockroachDB, YugabyteDB) you can
instead run several stateless replicas per site and let the database replicate.

---

## Quick start

On a Linux server with systemd, the installer starts the HSS immediately and enables it at boot. You can close your terminal after installation. The [normal installation guide](docs/CONFIGURATION.md) covers the build, dashboard login and first MME connection.

### Optional foreground federation demo

The commands below run a temporary federation with public test data. For a smaller exercise with one LTE subscriber, use the [one-SIM lab](docs/LAB.md). Both labs require Go 1.26 or later.

```bash
go build -o bin/hyperion-hss ./cmd/hyperion-hss && go build -o bin/hyperion-probe ./cmd/hyperion-probe
```

```bash
./bin/hyperion-hss -config deploy/dev/hss-dev.yaml -seed-demo
```

Open <http://127.0.0.1:18080> and sign in as `admin` with the password from
`data/initial-admin-password`. `-seed-demo` loads three
members on the test MCC 999 with numbers from Ofcom's drama range, five APN
profiles, two IMS service profiles, three roaming agreements and six SIMs using the public TS 35.207
test keys.

Drive it as an MME, S-CSCF or AAA server:

```bash
./bin/hyperion-probe -hss 127.0.0.1:13868 -origin-host mme01.epc.mnc070.mcc999.3gppnetwork.org -imsi 999700000000001 attach
```

```bash
./bin/hyperion-probe -hss 127.0.0.1:13868 -origin-host mme02.epc.mnc071.mcc999.3gppnetwork.org -imsi 999700000000001 -plmn 99971 attach
```

```bash
./bin/hyperion-probe -hss 127.0.0.1:13868 -origin-host scscf.ims.mnc070.mcc999.3gppnetwork.org -imsi 999700000000001 ims-register
```

```bash
./bin/hyperion-probe -hss 127.0.0.1:13868 -imsi 999700000000001,999700000000002 -rate 50 -duration 30s load
```

Other commands: `hyperion-hss keygen` prints a new 256-bit master key;
`hyperion-hss version`; `backup`, `backup-verify`, `restore` and `key-digest`;
`import-vectorcore`, `import-pyhss`, `import-osmo-hlr` and `import-open5gs`;
`plus-identities` (see [Backups, history and migration](#backups-history-and-migration)).

---

## Configuration

See [config.example.yaml](config.example.yaml) for every option. Environment
variables override the file, which is how secrets reach the container:

| Variable | Purpose |
|---|---|
| `HSS_CONFIG` | path to the YAML file |
| `HSS_MASTER_KEY` / `HSS_MASTER_KEY_FILE` | 32-byte key sealing K/OPc (hex or base64). Required with a shared database; identical on every site. |
| `HSS_DB_DRIVER`, `HSS_DB_DSN` | `sqlite` or `postgres` and its DSN |
| `HSS_SITE_ID`, `HSS_SITE_NAME`, `HSS_IND_BASE` | site identity and SQN slice |
| `HSS_ORIGIN_HOST`, `HSS_ORIGIN_REALM` | Diameter identity |
| `HSS_DIAMETER_LISTEN` | e.g. `tcp://:3868,sctp://10.0.0.5/10.1.0.5:3868` |
| `HSS_HTTP_LISTEN`, `HSS_METRICS_LISTEN` | API/console and metrics addresses |
| `HSS_ADMIN_USER`, `HSS_ADMIN_PASSWORD` | first administrator (created only when no users exist) |
| `HSS_REPLICATION_PEERS`, `HSS_REPLICATION_TOKEN` | `man-1=https://…,edi-1=https://…` enables replication |
| `HSS_SEED_DEMO`, `HSS_LOG_LEVEL` | demo data, log level |

### Diameter peers

With `allow_unknown_peers: false` only configured peers may connect. A peer
entry can restrict applications and federation members, or make the HSS dial
out, for example to a Diameter Routing Agent used for HSS-initiated requests:

```yaml
peers:
  - { host: "*.epc.mnc070.mcc999.3gppnetwork.org", applications: [S6a, S13], members: ["*"] }
  - { host: dra01.cnf.example, address: "10.0.0.20:3868", transport: sctp, connect: true }
routes:
  - { realm: "*", peers: [dra01.cnf.example] }
```

---

## 2G/3G, 5G and policy

**GSUP.** Enable `gsup` and point OsmoMSC and OsmoSGSN at port 4222. Peers are
named by their IPA serial number (the `ipa-name`), as osmo-hlr does, and can be
restricted with `allowed_sources` and `allowed_units`. A location update from a
new VLR sends LocationCancel to the old one; provisioning changes send
InsertSubscriberData; suspension withdraws the registration. Members need the
2G/3G service, and circuit-switched access needs `packet_and_circuit`.

**5G UDM.** Enable `5g.udm`; the AUSF, AMF and SMF reach it over HTTP/2
(cleartext prior knowledge or TLS). With `nrf` set it registers its NFProfile,
sends heartbeats and deregisters on shutdown, keeping the same NF instance id
across restarts. SUCIs are de-concealed with `5g.home_network_keys`. A
subscriber uses 5G when its member has the 5G service and the subscription has
5G enabled; `auth_method` chooses 5G-AKA or EAP-AKA′. SQNs are shared with 4G
and 2G/3G, so a SIM can move between generations freely.

**PCRF.** Enable `pcrf` and route the PGW's Gx and the P-CSCF's Rx to the HSS.
Each voice or video media component becomes a dedicated GBR bearer (QCI 1 and 2
by default); Rx uplink filters are rewritten into Gx form. Calls are released
when the PDN connection ends, the P-CSCF is told when a bearer is lost, and
`emergency_apns` (default `sos`) are accepted for any UE.

**USSD.** OsmoMSC hands USSD to the HLR over GSUP. Codes are routed in the
console (Profiles, USSD codes) by prefix: member codes before federation-wide
ones, longest prefix first. A route answers with a built-in handler (own
number, own IMSI, number and network, echo), forwards to a USSD entity
connected over GSUP (as osmo-hlr's EUSEs), or calls an HTTP application. The
application receives JSON (`session_id`, `imsi`, `msisdn`, `member`, `code`,
`input`, `state`) signed with `X-Hyperion-Signature` and answers `{"text":
"...", "end": false}` to show a menu, or plain text in the `CON ...` / `END
...` convention. Dialogues nobody answers end after `gsup.ussd_timeout`.

**SMS over GSUP.** With `gsup.smsc_routes` and `default_smsc`, mobile
originated messages go to the SMSC chosen by address and mobile terminated
ones reach the serving MSC/VLR or SGSN. When the subscriber is absent the SMSC
gets an error, message waiting data is kept, and the next location update or
READY-FOR-SM alerts every waiting SMSC, over GSUP or S6c.

**Inter-MSC handover.** Messages that name another GSUP client in their
Destination Name are relayed to it; unknown destinations and spoofed source
names get E Routing Error.

**Fair usage.** A usage policy (Profiles, Fair usage) gives an allowance per
day, week or month. The PCRF grants usage thresholds over Gx and counts what
the PGW reports at every site; once the allowance is used the APN-AMBR drops
to the throttle rate, or new sessions are refused, and full speed returns
when the period resets or an operator resets the allowance.

**P-CSCF restoration.** When an S-CSCF reports a failed P-CSCF (SAR-Flags) or
an operator asks, Hyperion sends IDR with the P-CSCF Restoration Request flag
to the MME and SGSN and PPR to the 3GPP AAA server, so the UE re-establishes
its IMS connection through a working P-CSCF.

**Built-in AUSF and 5G-EIR.** With `5g.udm.ausf` and `eir` (on by default) an
AMF can run 5G-AKA and equipment checks against Hyperion directly. Each
registers with the NRF as its own NF with a stable instance id.

## Activity, webhooks and auto-provisioning

Every authentication, location update, purge, IMS and 5G registration, device
change, data session, allowance change, SMS, USSD request and provisioning
action is an event. Events go to the subscriber's activity timeline (kept for
`events.retention`), to the console's live Activity page, to
`GET /api/v1/events/stream` (Server-Sent Events) and to webhooks. Webhooks
are configured under Admin, scoped to a member or the whole federation, and
receive JSON signed with HMAC-SHA256 (`X-Hyperion-Signature: sha256=...` over
the `X-Hyperion-Timestamp`, a dot and the body), retried twice.

A member can turn on auto-provisioning: a SIM from its inventory that
authenticates without a subscription gets one from the member's template
(APNs, circuit switching, SMS, IMS, 5G, fair usage policy) and the next free
number in its mobile ranges.

## Backups, history and migration

`hyperion-hss backup` and the console write `.hbk` bundles: every record, SIM
key (Ki, OPc, card secrets), SQN, device database entry and audit entry,
encrypted with AES-256-GCM in authenticated chunks keyed from the master key (or
`backup.key_file`, or a passphrase). Keys are re-sealed on restore, so a bundle
restores onto an HSS with a different master key. Scheduled backups run with
`backup.interval`. `hyperion-hss key-digest` prints a SHA-256 summary of every
Ki and OPc: equal digests prove two systems hold identical keys.

Every provisioning change is kept in the operation history with the account
that made it; the console shows what changed and reverts it.

**From VectorCore.** `hyperion-hss import-vectorcore -vectorcore-config hss.yaml
-key-file /etc/hyperion-hss/master.key -out vectorcore.hbk -config-out
hyperion.yaml` reads the VectorCore database inside one read-only transaction
and writes a verified bundle and a configuration that keeps VectorCore's
Diameter identity, listeners, GSUP, PCRF and UDM settings. It carries
subscribers, AUC keys and SQNs (unassigned SIMs become SIM inventory), APNs,
charging rules and TFTs, Milenage algorithm profiles, IMS subscribers with their
iFC templates, EIR rules, IMSI and IMEI history, the TAC database, roaming rules,
serving state and the operation log. VectorCore's PostgreSQL computes the key
digest of its own `auc` table, and the import fails unless it matches the
bundle.

**Check the visited network your P-CSCFs send.** VectorCore and PyHSS ignore
the Visited-Network-Identifier in Cx UAR and SWx MAR. Hyperion checks it
against federation policy and accepts only the member's realm, IMS domain and
other realms. If your P-CSCFs send a network name in P-Visited-Network-ID (for
example `lodestar`), add it under the member's other realms before switching.
Otherwise IMS registrations are refused with DIAMETER_ERROR_ROAMING_NOT_ALLOWED
(5004), and the log shows "IMS registration refused by federation policy".

**Numbers with and without the '+'.** The VectorCore and PyHSS templates write
number identities without the '+' (`sip:447700900123@ims.example`,
`tel:447700900123`), and the importers keep them that way. The 3GPP form is
E.164 with it. Cx and Sh accept either spelling. An I-CSCF or AS that asks for
`tel:+447700900123` finds a subscriber provisioned as `tel:447700900123`,
along with its implicit set and registration state. Registrations stay under
the provisioned spelling. When both spellings are provisioned, the exact one
wins. Sh repository data and Sh subscriptions are the exception: they are kept
under the spelling the AS used, so an AS should use one spelling throughout.

`hyperion-hss plus-identities -config hss.yaml [-member ID] [-apply]` rewrites
each subscriber's own number identities into E.164 with the '+'. Those are the
identities whose number is the subscriber's MSISDN or one of its additional
MSISDNs. The registrations in the IMS serving state are rewritten with them.
IMSI-derived identities, names, wildcards and `tel:` numbers with a
`phone-context` are left alone, and so are Sh repository data and
subscriptions. Without `-apply` nothing is written, and the command prints a
JSON report per member: the subscribers, identities and serving states it
would change. With `-apply`, each change is an ordinary edit in the operation
history under the actor `plus-identities`, so the console can revert it. A
running HSS answers with the new spelling at once, with no restart.

**Run `-apply` only once no Kamailio S-CSCF serves the subscribers.** A
Kamailio IMS set up for those templates keys its registrations and number
lookups on the digits-only identities. After the rewrite, the Cx user data
gives its S-CSCF the '+' identities, which no longer match. Read the report
first, and apply it when the last such S-CSCF has been retired.

**From PyHSS.** `hyperion-hss import-pyhss` reads PyHSS's schema the same way,
from PostgreSQL or SQLite (`database.db_type: sqlite` in the PyHSS
configuration).

**From osmo-hlr.** `hyperion-hss import-osmo-hlr -db hlr.db -member-id ...
-mcc ... -mnc ... -key-file ... -out osmo.hbk` reads subscribers, extra
MSISDNs, APNs, network access modes and MILENAGE, XOR and TUAK keys. SQNs are
converted to Hyperion's IND layout so SIMs keep authenticating. 2G-only
COMP128 SIMs are listed as warnings.

**From Open5GS.** Export the collection with `mongoexport --db open5gs
--collection subscribers --jsonArray --out subscribers.json`, then
`hyperion-hss import-open5gs -in subscribers.json ...`. Sessions become APN
profiles (with static addresses), PCC rules become charging rules, slices
become the 5G NSSAI, and AMBR, ODB, access restrictions, OP or OPc and SQN carry
over.

Every importer writes the same verified, encrypted bundle, restored with
`hyperion-hss restore`.

## Operator console and API

The console (served at `/`) follows the lodestarnetworks.co.uk design language
and covers: overview with live signalling charts; federation members with
roaming rules; subscriber search, live serving state across 2G/3G, 4G and 5G,
device and IMEI history, policy sessions, profile, IMS identities, write-only
keys, actions and change history with revert; the SIM inventory; APN and IMS
service profiles with an iFC editor and templates; charging rules; the roaming
agreement matrix with a policy simulator; numbering utilisation; EIR lists with
regular expressions and IMSI binding, the TAC device database and IMEI
sightings; Diameter, GSUP, UDM and PCRF status with a live, redacted signalling
trace; replication health; audit log; backups and key digest; users, API keys,
a vector calculator and SUCI tools.

Everything in the console uses the REST API under `/api/v1`, described by
OpenAPI 3.1 at `/api/v1/openapi.json`. Authenticate with
a session (`POST /api/v1/auth/login`) or an API key (`Authorization: Bearer
hyp_…`). Main resources:

```
GET/POST        /api/v1/members                 PUT/DELETE /api/v1/members/{id}
GET/POST        /api/v1/subscribers             GET/PUT/DELETE /api/v1/subscribers/{imsi}
PUT             /api/v1/subscribers/{imsi}/keys
GET             /api/v1/subscribers/{imsi}/state
POST            /api/v1/subscribers/{imsi}/actions/{cancel-location|push-profile|ims-deregister|reset-sqn|clear-state|alert-sms}
POST            /api/v1/subscribers/import      (SIM vendor CSV or JSON array)
GET/POST/PUT    /api/v1/apn-profiles, /api/v1/ims-profiles, /api/v1/charging-rules, /api/v1/roaming, /api/v1/equipment
POST            /api/v1/roaming/check           (policy simulator)
GET             /api/v1/numbering, /api/v1/diameter/peers, /api/v1/diameter/trace, /api/v1/replication, /api/v1/audit
GET             /api/v1/subscribers/{imsi}/imei-history, /api/v1/subscribers/{imsi}/sessions, /api/v1/interfaces
GET/POST        /api/v1/sims, /api/v1/sims/import (SIM batch CSV with keys)
GET/POST        /api/v1/tac, /api/v1/tac/import, /api/v1/equipment/sightings?imei=
GET/POST        /api/v1/backups, /api/v1/backups/{name}, /api/v1/backups/restore, /api/v1/system/key-digest
GET/POST        /api/v1/history, /api/v1/history/{seq}/revert
GET/POST/PUT    /api/v1/ussd-routes, /api/v1/usage-policies, /api/v1/webhooks (+ /{id}/test, /{id}/deliveries)
GET             /api/v1/events, /api/v1/events/stream, /api/v1/subscribers/{imsi}/events
GET/POST        /api/v1/subscribers/{imsi}/usage, /api/v1/subscribers/{imsi}/usage/reset
POST            /api/v1/subscribers/{imsi}/actions/pcscf-restore
```

Provisioning changes are pushed to the network automatically: profile edits
send Insert-Subscriber-Data to the serving MME/SGSN and Push-Profile to the
S-CSCF; suspending or deleting a subscriber sends Cancel-Location and
Registration-Termination.

---

## Deployment

### Linux server with systemd

Follow the [service installation guide](docs/CONFIGURATION.md) to install `hyperion-hss.service`. For an existing installation, check `systemctl status hyperion-hss` to see whether it is running.

### Container

```bash
docker build -t hyperion-hss:1.2.2 --build-arg VERSION=1.2.2 .
```

The image is distroless, runs as UID 65532 with a read-only root filesystem,
and exposes 3868/tcp, 3868/sctp, 5658/tcp (TLS), 8080 (API/console) and 9090
(metrics).

### Kubernetes

Supply the repository and tag of the HSS image you built and pushed to your own registry.

```bash
helm install lon1 deploy/helm/hyperion-hss --set site.id=lon-1 --set diameter.originRealm=cnf.example.net \
  --set image.repository=registry.example.com/hyperion-hss --set-string image.tag=1.2.2
```

One release is one site. The chart provides a StatefulSet with per-pod
Diameter identity, TCP and SCTP services, startup/liveness/readiness probes,
a PodDisruptionBudget, zone topology spread, optional NetworkPolicy,
ServiceMonitor and Ingress, and a generated secret (master key, admin password,
replication token) that survives upgrades. With SQLite the chart enforces one
replica per site; use a shared database for more.

On SIGTERM the HSS fails readiness, sends DPR (`REBOOTING`) to every peer,
drains in-flight requests and closes the database.

### Observability

- `/healthz` (liveness) and `/readyz` (database and Diameter listeners)
- `/metrics`: `hss_diameter_requests_total{app,command,result,direction}`,
  `hss_diameter_request_duration_seconds`, `hss_diameter_peers{state}`,
  `hss_auth_vectors_total{type,member}`, `hss_auth_resync_total`,
  `hss_location_updates_total{member,node,result,roaming}`,
  `hss_roaming_decisions_total{home,visited,service,result}`,
  `hss_ims_server_assignments_total`, `hss_subscribers{member,status}`,
  `hss_eps_attached`, `hss_ims_registered`, `hss_replication_lag_seconds`,
  `hss_initiated_procedures_total{procedure,result}`
- Structured JSON logs; Diameter and GSUP message trace in the console with
  XRES, KASME, CK, IK, Kc, HA1, SMS content and USSD text redacted.
- A Grafana dashboard: [deploy/grafana/hyperion-hss.json](deploy/grafana/hyperion-hss.json).

---

## Security

- K and OPc/TOPc are sealed with AES-256-GCM bound to the IMSI and never leave
  the HSS. Supplying OP or TOP derives the per-SIM OPc/TOPc; the operator
  value is not stored.
- Passwords use PBKDF2-HMAC-SHA256 (600,000 iterations); API keys are stored as
  SHA-256 hashes and shown once.
- Sessions are HMAC-signed, HttpOnly, SameSite=Strict cookies; state-changing
  requests also require a custom header (CSRF protection). Login is rate
  limited. Responses carry a strict Content-Security-Policy.
- Roles: `admin`, `operator`, `viewer`, each federation-wide or scoped to one
  member. Every change is written to the audit log with actor and site.
- Diameter over TLS with optional mutual authentication; peers can be
  allow-listed and scoped to members.

---

## Development

```bash
go test ./...
```

The suite includes the official MILENAGE and TUAK vectors, Keccak against the
standard library's SHA-3, KDFs against an independent implementation, store
and replication convergence tests, and end-to-end tests that boot the whole HSS
and drive it as MMEs (including go-diameter as an independent client), an
S-CSCF, an application server, a 3GPP AAA server, an SMS-GMSC, a GMLC and a BSF. It also covers federation
roaming rules and API member separation. Run with `-race` for the race
detector.

```
cmd/hyperion-hss   server and command-line tools
cmd/hyperion-probe      MME / S-CSCF / AAA test client and load generator
internal/diameter  RFC 6733 stack, dictionary, peers, transports
internal/auth      MILENAGE, TUAK, XOR, KDFs, SQN, SUCI
internal/s6a …     S6a/S13, cx, sh, swx, zh, s6c (+SLh) applications
internal/federation CNF policy engine
internal/store     SQLite/PostgreSQL document store and change journal
internal/replication multi-site sync
internal/api, internal/web  REST API and console
deploy/            Helm chart and local lab profile
```

## License

Hyperion HSS is released under the [Apache License 2.0](LICENSE).
The Go runtime and third-party modules retain their own [licenses and notices](THIRD_PARTY_NOTICES.txt).
