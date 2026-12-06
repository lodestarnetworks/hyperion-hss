# Optional one-SIM lab for Hyperion HSS

This lab runs the Home Subscriber Server on one Linux machine. You’ll sign in to its dashboard, then ask it for the test SIM’s authentication and internet settings. You need **Go 1.26 or newer**, `curl`, and a fresh copy of the HSS source. The first build downloads Go modules. Open both terminals in the folder containing `go.mod`.

This exercise starts a foreground process and stores its database under `./data/`. Use a disposable VM or a separate lab host. The normal service uses the same default ports. If your aim is to install HSS on a server, follow the [Linux service installation](CONFIGURATION.md).

## 1. Build and add the test SIM (Terminal 1)

Run this block once. It creates a private `data/` directory and uses the bundled sample to provision one subscriber with the `internet` APN.

```bash
umask 077
mkdir -p bin data
CGO_ENABLED=0 go build -trimpath -o bin/ ./cmd/...
test -s data/master.key || ./bin/hyperion-hss keygen >data/master.key

./bin/hyperion-hss import-open5gs -in deploy/lab/subscriber.json \
  -member-id lab -site-id lab -mcc 001 -mnc 01 \
  -key-file data/master.key -out data/subscriber.hbk
./bin/hyperion-hss restore -config deploy/lab/hss.yaml -in data/subscriber.hbk
```

Look for `restored into sqlite database` and `(1 subscribers)`. Keep `data/master.key` with the database for future starts. The sample SIM uses public test credentials.

## 2. Start the HSS (Terminal 1)

```bash
./bin/hyperion-hss -config deploy/lab/hss.yaml
```

Leave this terminal running. To stop the HSS, press **Ctrl+C**. To run this temporary lab again, return to this folder and repeat just this command. A normal service installation starts automatically at boot.

## 3. Check readiness and sign in (Terminal 2)

```bash
curl --noproxy '*' -fsS http://127.0.0.8:18080/readyz
```

A healthy HSS returns `{"database":"ok","diameter":"ok","ready":"ok"}`. Open the [HSS dashboard](http://127.0.0.8:18080/) in a browser on the same machine. The username is **admin**. Read its generated first-login password locally with the command below.

```bash
cat data/initial-admin-password
```

In the dashboard, open **Subscribers** and find **001010000000001**. Keep the password private. You can change it under **Admin → Users** by editing the admin account.

## 4. Check the subscriber over S6a (Terminal 2)

S6a is the connection an LTE MME uses to ask the HSS about a subscriber. The supplied probe acts as the MME for this check.

```bash
./bin/hyperion-probe -hss 127.0.0.8:3868 -origin-host mme.localdomain \
  -origin-realm localdomain -dest-realm localdomain \
  -plmn 00101 -imsi 001010000000001 attach
```

Look for `AIA` (authentication answer), then `ULA` (location update answer) and `APN internet` with context **1** and **QCI 9**. You have now verified that the running HSS serves the test subscriber’s profile.

To connect a simulated phone and check data transfer through the MME, HSS and both gateways, follow the [complete LTE lab quick start](https://github.com/lodestarnetworks/hyperion-mme/blob/main/docs/LTE-QUICKSTART.md).

## Optional Open5GS MME setup

After the probe exits, use the same HSS as the subscriber database for an Open5GS lab. In the MME YAML, `mme.freeDiameter` points to its Diameter configuration file. Set the corresponding directives in that file as shown below. Keep the package’s existing dictionary and TLS credential paths. These transport settings are for a single-host loopback lab.

```text
Identity = "mme.localdomain";
Realm = "localdomain";
ListenOn = "127.0.0.2";
ConnectPeer = "hss.localdomain" {
    ConnectTo = "127.0.0.8";
    Port = 3868;
    No_SCTP;
    No_TLS;
};
```

| Where | Value to match |
| --- | --- |
| HSS | `deploy/lab/hss.yaml` allows peer `mme.localdomain` for member `lab`. Hyperion HSS needs exclusive use of `127.0.0.8:3868`. |
| MME and eNodeB | Use PLMN **001/01** in the MME’s GUMMEI and TAI. Match the TAC to the eNodeB. |
| UE or simulator | Use IMSI **001010000000001**, AMF **8000**, and the K and OPc in the [test subscriber](../deploy/lab/subscriber.json). |
| Gateway | Configure APN **internet** with IPv4 and an address pool. |

Start the MME and look for `mme.localdomain` in the dashboard’s **Diameter** view. Attach the lab UE, check its assigned IPv4 address and send traffic through the bearer. With Hyperion MME, use the same realm, peer names, HSS address and TCP transport.

**Verified combination.** Hyperion HSS 1.2.2 served Open5GS MME 2.8.0, SGW-C/U and SMF/UPF in an isolated lab. One simulated UE attached, exchanged an IPv4 echo over `internet`, and detached. The recorded S6a exchanges included AIR/AIA and ULR/ULA. The same LTE procedure passed with Hyperion MME 1.3.2 and either implementation’s complete SGW and PGW. IMS and emergency services need separate end-to-end checks.

| If you see… | Check… |
| --- | --- |
| Address already in use | A second HSS may own `127.0.0.8:3868`, or a process may own console port `18080`. |
| HSS ready but no MME peer | Check the MME's Origin-Host, realm and TCP destination against `deploy/lab/hss.yaml`. |
| SIM rejected | Check the leading zeros in the IMSI and MNC, K versus OPc, AMF, and the allowed member. |
| Profile returned but no UE data | Check the MME-to-SGW S11 connection, gateway APN, address pool and routing. |

For separate hosts, configure a reachable Diameter listener and advertised IP, protect the signalling connection, and keep the console private. See the [HSS configuration reference](../config.example.yaml), [Open5GS MME template](https://github.com/open5gs/open5gs/blob/main/configs/open5gs/mme.yaml.in) and [freeDiameter peer template](https://github.com/open5gs/open5gs/blob/main/configs/freeDiameter/mme.conf.in).
