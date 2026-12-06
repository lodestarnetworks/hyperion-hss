# Install Hyperion HSS on a Linux server

For a normal installation, systemd starts the HSS immediately, keeps it running after you sign out, and starts it again at boot. If the service is already installed, skip to [Check the service](#2-check-the-service).

If you just want to try HSS with a sample SIM, use the [optional foreground lab](LAB.md) on a separate lab machine. That exercise uses its own database and stops when you press Ctrl+C.

## 1. Install the service

You need a Linux host running systemd, Git, Go 1.26 or later, curl and sudo access. The first build downloads Go modules. If you already have the source, start in the folder containing `go.mod` and skip the clone.

```bash
git clone https://github.com/lodestarnetworks/hyperion-hss.git
cd hyperion-hss
mkdir -p bin
CGO_ENABLED=0 go build -trimpath -o bin/ ./cmd/...
sudo ./deploy/install.sh
```

The installer creates a dedicated `hyperion-hss` service account, writes the initial configuration and generates a private master key for subscriber secrets. A new HSS starts with an empty subscriber list. You can close the terminal when installation finishes.

## 2. Check the service

Run these commands on the HSS server. The HTTP check uses the new installer’s default address. On an existing deployment, use the dashboard address configured for that site.

```bash
systemctl is-active hyperion-hss
systemctl is-enabled hyperion-hss
curl --noproxy '*' -fsS http://127.0.0.8:18080/readyz
```

Expect `active`, then `enabled`. The readiness response should report `ok` for `database`, `diameter` and `ready`. If a check fails, inspect `systemctl status hyperion-hss` and the recent log entries with `sudo journalctl -u hyperion-hss -b -n 50 --no-pager`.

## 3. Sign in to the dashboard

On the HSS server, read the generated password for the **admin** account.

```bash
sudo cat /var/lib/hyperion-hss/initial-admin-password
```

With a browser on the server itself, open [the local HSS dashboard](http://127.0.0.8:18080/). From a different computer, use SSH to reach the private dashboard. Run this command on that computer, replacing `user@hss-host` with the SSH login you use for the HSS server.

```bash
ssh -N -L 127.0.0.1:18081:127.0.0.8:18080 user@hss-host
```

Keep this SSH session open while you use [the forwarded dashboard](http://127.0.0.1:18081/). Closing the tunnel closes your browser connection to the dashboard. The HSS service keeps running. Sign in, then change your password under **Admin → Users**.

## 4. Connect your own MME

The initial Diameter listener is `127.0.0.8:3868` over TCP. Before connecting an MME from another machine, edit `/etc/hyperion-hss/hss.yaml` on the HSS server. The [installed configuration template](../deploy/systemd/hss.yaml) includes an example MME peer.

| Setting | What to enter |
| --- | --- |
| `diameter.origin_host` and `diameter.origin_realm` | The HSS Diameter name and realm the MME is configured to use. |
| `diameter.listen` and `diameter.host_ips` | Bind the Diameter listener to the HSS address reachable from the MME. Advertise that address in `host_ips`. Use a transport and port configured on both ends. |
| `diameter.peers` | Add the MME’s actual Diameter Origin-Host. Allow `S6a` and the member ID whose subscribers this MME serves. Keep `allow_unknown_peers: false`. |

Apply the YAML changes with `sudo systemctl restart hyperion-hss`. Point the MME at the HSS address, then open **Diameter** in the dashboard to check that the peer has connected.

Use the dashboard to provision a SIM.

1. Choose **Federation → Add member**. Use the member ID you allowed in the peer settings, your network’s MCC and MNC, and its assigned number range.
2. Choose **Profiles → New APN profile**. Set the APN to the data service name your phone and gateway use.
3. Choose **Subscribers → New subscriber**, select the member and APN profile, then enter the identity and authentication details supplied for that SIM.

See the [configuration reference](../config.example.yaml) for other deployment settings.

## Day-to-day operation

| What you want to do | Command |
| --- | --- |
| See whether the HSS is running | `systemctl status hyperion-hss` |
| Follow the logs | `sudo journalctl -u hyperion-hss -f` |
| Stop the service for maintenance | `sudo systemctl stop hyperion-hss` |
| Start it again after maintenance | `sudo systemctl start hyperion-hss` |
| Restore automatic startup if someone disabled it | `sudo systemctl enable --now hyperion-hss` |

For this installation, the configuration is `/etc/hyperion-hss/hss.yaml`, the master key is `/etc/hyperion-hss/master.key`, and SQLite stores subscriber data under `/var/lib/hyperion-hss/`.

To upgrade an installation made with this installer, open **Admin → Backups → Back up now** and copy the encrypted bundle off the server. Keep a separate protected copy of the configuration and master key. Build the updated source and rerun `sudo ./deploy/install.sh` during a maintenance window. It preserves these files and restarts the service with the updated binary. Recheck readiness after the restart. If the HSS is managed by another installer or deployment system, use that system’s upgrade procedure. [Backups and recovery](../README.md#backups-history-and-migration)
