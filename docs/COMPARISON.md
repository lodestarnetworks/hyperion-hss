# Hyperion HSS compared with open-source HSS, HLR and UDM projects

Checked on 3 December 2026 against each project's own documentation: the
[Open5GS feature list and release notes](https://open5gs.org/open5gs/features/) (v2.8.0),
the [PyHSS README and docs](https://github.com/pyhss/pyhss), the
[OsmoHLR user manual 1.9.5](https://ftp.osmocom.org/docs/osmo-hlr/1.9.5/osmohlr-usermanual.pdf),
the [SigScale HSS repository](https://github.com/sigscale/hss), and the free5GC,
OpenAirInterface (openair-hss and CN5G) and OpenIMSCore FHoSS documentation.
The VectorCore column covers the migration source supported by the importer.

"Not documented" means the project's documentation does not mention the
feature; it may still exist in code. Hyperion entries are covered by the test
suite unless marked otherwise.

## Interfaces

| Interface | Hyperion | Open5GS | PyHSS | osmo-hlr | free5GC | OAI | FHoSS | SigScale | VectorCore |
|---|---|---|---|---|---|---|---|---|---|
| S6a/S6d (MME, SGSN) | Yes, with HSS-initiated CLR, IDR, DSR, RSR | Yes | Yes | No | No | Yes (openair-hss) | No | No | Yes |
| S13 (EIR) | Yes | Device list only | Yes | IMEI check over GSUP | No | Not documented | No | No | Yes |
| Cx (I/S-CSCF) | Yes, with RTR and PPR | Yes | Yes | No | No | No | Yes | Procedures as an Erlang API, no Diameter stack | Yes |
| Sh (application servers) | Yes, 17 data references, SNR and PNR | Not documented | Yes | No | No | No | Yes | Planned | Yes |
| SWx (Wi-Fi calling) | Yes, with PPR | Yes | Not documented | No | No | No | No | No | Not documented |
| Zh (GBA) | Yes | No | No | No | No | No | Yes | No | No |
| S6c (SMS) and SLh (GMLC) | Yes | Not documented | SLh | No | No | No | No | No | Partial |
| Gx and Rx (PCRF) | Yes, VoLTE and video bearers, emergency | Yes | Gx documented | No | PCF (5G) | No | No | No | Yes |
| GSUP (OsmoMSC, OsmoSGSN) | Yes | No | Yes | Yes | No | No | No | No | Yes |
| Nudm (5G UDM) | Yes | Yes | No | No | Yes | Yes (CN5G) | No | No | Yes |
| Nausf (5G AUSF) | Yes, built in | Separate NF | No | No | Separate NF | Separate NF | No | No | Not documented |
| N5g-eir (5G-EIR) | Yes | No | No | No | No | No | No | No | No |
| S6t (SCEF monitoring) | No | No | No | No | No | Yes (openair-hss Rel-14) | No | No | No |
| MAP over SIGTRAN | No | No | No | No | No | No | No | No | No |

## 2G and 3G services

| Capability | Hyperion | osmo-hlr | PyHSS | VectorCore |
|---|---|---|---|---|
| Authentication over GSUP, AUTS resync | Yes | Yes | Yes | Yes |
| USSD: built-in answers | Yes (own number, IMSI, info, echo) | Yes (own number, IMSI, idle) | Not documented | Not documented |
| USSD: external entities over GSUP | Yes | Yes | Not documented | Not documented |
| USSD: HTTP applications with menus, signed requests | Yes | No | No | No |
| USSD codes per federation member | Yes | No | No | No |
| SMS over GSUP: MO to SMSC, MT to the serving MSC | Yes | Yes | Not documented | Not documented |
| Message waiting data and READY-FOR-SM alerts | Yes, shared with S6c | Partial | Not documented | Partial |
| Inter-MSC handover routing (E interface) | Yes | Yes | No | No |
| Create subscribers on first use | Yes, from the SIM inventory with keys | Yes, without keys | No | No |
| COMP128 (2G-only SIMs) | No | Yes | No | No |
| MILENAGE, XOR test algorithm, TUAK | All three | MILENAGE, XOR | MILENAGE | MILENAGE |
| mslookup (distributed GSM) | No | Yes | No | No |

## IMS

| Capability | Hyperion | FHoSS | Open5GS | PyHSS |
|---|---|---|---|---|
| Implicit registration sets, barring, iFC editor | Yes | Yes | Partial | Templates |
| iFC XML templates | Yes | No | No | Yes |
| Wildcarded IMPU and PSI (TS 23.003 form) | Yes | Yes | No | No |
| PSI direct routing to the hosting AS | Yes | Yes | No | No |
| PSI activation over Sh | Yes | Yes | No | No |
| DSAI over Sh | Yes | Yes | No | No |
| HSS-based P-CSCF restoration (TS 23.380) | Yes, over S6a and SWx | No | No | No |
| Digest-AKAv1, AKAv2, SIP Digest | Yes | Yes | AKAv1 | AKAv1 |

## 5G

| Capability | Hyperion | Open5GS | free5GC | OAI CN5G |
|---|---|---|---|---|
| 5G-AKA and EAP-AKA' vectors | Yes | Yes | Yes | Yes |
| SUCI profiles A and B | Yes, with point validation | Yes | Yes | Not documented |
| SDM data sets, change notifications | Yes | Yes | Yes | Yes |
| UECM AMF and SMF registration | Yes, old AMF deregistered | Yes | Yes | Yes |
| Built-in AUSF in the same process | Yes | No | No | No |
| NRF registration | Yes, with SUPI and GPSI ranges per member | Yes | Yes | Yes |
| 5G and 4G share one SQN | Yes | Yes | Not applicable | Not applicable |

## Policy

| Capability | Hyperion | Open5GS | PyHSS | VectorCore |
|---|---|---|---|---|
| Predefined charging rules with TFTs | Yes | Yes | Yes | Yes |
| Rx media to dedicated bearers | Yes | Yes | Not documented | Yes |
| Fair usage allowances (Gx usage monitoring) | Yes, daily, weekly, monthly, counted across sites | No | No | No |
| Throttle or block when used up, restore at reset | Yes | No | No | No |
| Emergency sessions for unknown UEs | Yes | No | Partial | Yes |

## Operations

| Capability | Hyperion | Open5GS | PyHSS | osmo-hlr | free5GC | VectorCore |
|---|---|---|---|---|---|---|
| Web console | Yes | Yes | No | No (VTY) | Yes | Not documented |
| REST API with OpenAPI description | Yes | No | Yes (Swagger) | No (CTRL) | REST API | REST API |
| Multi-tenant with member separation | Yes | No | No | No | Tenants in the console | No |
| Active-active sites with conflict-free SQNs | Yes | No | Serving state sync only | No | No | No |
| Subscriber activity timeline | Yes | No | IMEI history | No | No | IMEI history |
| Webhooks and a live event stream | Yes, signed, retried | No | SIM swap webhook | No | No | No |
| Prometheus metrics | Yes | AMF, MME and SMF | Yes | No | Not documented | Not documented |
| Grafana dashboard | Yes | No | Yes | No | No | No |
| Ki and OPc sealed at rest | AES-256-GCM | No | No | No | No | No |
| Encrypted backups with a key proof | Yes | No | No | No | No | Database dump |
| Operation history with revert | Yes | No | Operation log | No | No | Operation log |
| Migration from other HSSs | VectorCore, PyHSS, osmo-hlr, Open5GS | No | No | OsmoNITB | No | No |
| Storage | SQLite, PostgreSQL, CockroachDB, YugabyteDB | MongoDB | MySQL, PostgreSQL, SQLite | SQLite | MongoDB | PostgreSQL |

## Where others still lead

- **osmo-hlr** authenticates 2G-only SIMs with COMP128 and offers mslookup for
  distributed GSM. Hyperion needs USIMs (MILENAGE, TUAK or XOR) for keys.
- **OAI's openair-hss** has S6t for SCEF monitoring events.
- **Open5GS and free5GC** are complete cores: they ship a PCF, UDR, NSSF, BSF
  and SEPP besides the UDM and AUSF. Hyperion is the subscriber side of the
  core and works with their AMF, SMF and PCF.
- **PyHSS** reads MySQL directly. Hyperion imports PyHSS from PostgreSQL or
  SQLite, so a MySQL PyHSS is copied first (for example with pgloader).
