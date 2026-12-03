# yesod firewall lockdown

Last audited: 2026-12-03

## Host facts

| Item | Value |
|---|---|
| OS | Ubuntu 26.04.1 LTS |
| LAN interface | `enp5s0` |
| LAN address | `192.168.0.104/24` |
| Wi-Fi interface | `wlo1` (currently down) |
| Tailscale address | `100.75.203.27` |
| MagicDNS name | `yesod.tail75d86e.ts.net` |

## Service inventory

Reachability below is the intended state after the script runs.

| Service | Port(s) | Reachability | Auth |
|---|---|---|---|
| SSH | `22/tcp` | LAN + Tailscale | Keys only |
| Pi-hole DNS | `53/tcp`, `53/udp` | LAN + Tailscale | n/a |
| Pi-hole admin | `80/tcp`, `443/tcp` | LAN + Tailscale | Password |
| Jellyfin | `8096/tcp`, `7359/udp` | LAN + Tailscale | App accounts |
| Audiobookshelf | `13378/tcp` | LAN + Tailscale | App accounts |
| Calibre-Web-Automated | `8083/tcp` | LAN + Tailscale | App accounts |
| Gonic | `8080/tcp` | LAN + Tailscale | App accounts |
| Prowlarr | `9696/tcp` | LAN + Tailscale | Forms auth |
| Sonarr | `8989/tcp` | LAN + Tailscale | Basic auth |
| Deluge Web | `8112/tcp` | LAN + Tailscale | Web password (non-default) |
| Deluge peer | `50430/tcp`, `50430/udp` | LAN + Tailscale + WAN | Protocol |
| Nicotine+ | `2234/tcp` | LAN + WAN (binds LAN IP) | Protocol |
| Netdata | `19999/tcp` | LAN + Tailscale | **None** (follow-up) |
| FlareSolverr | `8191/tcp` | localhost only | **None** |
| OpenChamber | `8443/tcp` via Tailscale Serve | Tailscale only | Tailscale identity |
| Deluge daemon | `58846/tcp` | localhost only | n/a |
| CUPS | `631/tcp` | localhost only | n/a |

## What was wrong

- `/etc/ufw/ufw.conf` had `ENABLED=no`. UFW was installed but was not filtering.
- Docker-published ports bypass UFW through the `DOCKER` chain:
  Pi-hole `53/80/443`, Jellyfin `8096`, Gonic `8080`, Calibre-Web `8083`,
  Prowlarr `9696`, Audiobookshelf `13378`, FlareSolverr `8191`.
- SSH listened on `0.0.0.0:22` and password authentication was still available.
- Avahi/mDNS and CUPS browsing were enabled and active.
- Sonarr had `AuthenticationRequired=DisabledForLocalAddresses`, so LAN
  clients bypassed login.
- FlareSolverr had no authentication and was published on `0.0.0.0:8191`.
- Deluge's peer port was `50430`; it must stay fixed so the firewall rule
  remains valid across restarts.
- Nicotine+ listens on `192.168.0.104:2234` (LAN address only).

## Policy implemented

| Source | Access |
|---|---|
| LAN `192.168.0.0/24` | all services |
| Tailscale (`tailscale0` + `100.64.0.0/10`) | all services |
| Docker networks `172.16.0.0/12` | host services (for example Prowlarr to Sonarr) |
| Public internet | only `50430/tcp+udp` (Deluge), `2234/tcp` (Nicotine+), `41641/udp` (Tailscale direct) |
| Everything else | deny |

## App hardening enabled for this host

The `HOST CONFIG` block turns on the optional hardening flags:

- `SSH_KEY_ONLY=true`: installs
  `/etc/ssh/sshd_config.d/99-yesod-hardening.conf` with
  `PasswordAuthentication no`, `KbdInteractiveAuthentication no`,
  `PubkeyAuthentication yes`, and `PermitRootLogin no`. The script validates
  the result with `sshd -t`, reloads SSH, verifies the effective `sshd -T`
  settings, and refuses to disable password authentication if `hoelk` has no
  usable public key in `authorized_keys`.
- `DISABLE_LAN_ADVERTISING=true`: disables `avahi-daemon.socket`,
  `avahi-daemon.service`, and `cups-browsed.service`.
- `SONARR_AUTH_ENABLE=true`: sets Sonarr's `AuthenticationRequired` to
  `Enabled` and restarts Sonarr. Prowlarr keeps working because its Sonarr
  integration uses an API key.
- `FLARESOLVERR_LOCALHOST=true`: changes the Prowlarr compose port mapping to
  `127.0.0.1:${PORT:-8191}:8191` and recreates the FlareSolverr container.
  Prowlarr still reaches it by container name over the `arr` network.
- `DELUGE_PIN=true`: pins Deluge to `random_port=False` and
  `listen_ports=(50430,50430)`. The script first tries `deluge-console` as
  `debian-deluged`, then verifies `core.conf`. If the values are still wrong,
  it stops `deluged`, edits `/var/lib/deluged/config/core.conf` directly, and
  restarts the service.

## Run

From the repo root:

```bash
sudo hosts/yesod/firewall-lockdown.sh
```

The script:

1. Backs up `/etc/ufw`, iptables, Deluge's `core.conf`, and any app
   configuration it will change to
   `/root/firewall-backup-yesod-<timestamp>/`.
2. Applies the optional SSH, Avahi/CUPS, Sonarr, and FlareSolverr changes.
3. Pins Deluge to `50430`.
4. Installs `/usr/local/sbin/docker-lan-tailnet-only.sh` and
   `docker-lan-tailnet-only.service`, then enables and applies them.
5. Replaces the UFW rules and enables UFW.
6. Reasserts the Docker rules after UFW starts, runs local reachability checks,
   and runs a simulated public-source test from a network namespace.
7. Writes a log to `/tmp/opencode/firewall-lockdown-yesod-<timestamp>.log`.

Keep the current session open. After the script finishes, open a **new** SSH
session over LAN or Tailscale and confirm it works before closing the old one.

## Verify

On the host:

```bash
sudo ufw status verbose
sudo iptables -S DOCKER-USER
sudo iptables -C FORWARD -j DOCKER-USER && echo "Docker jump OK"
sudo systemctl is-active docker-lan-tailnet-only.service
sudo ss -tulpn
sudo sshd -T | grep -E '^(passwordauthentication|kbdinteractiveauthentication|permitrootlogin)\b'
```

From a LAN device without Tailscale:

```bash
curl -I http://192.168.0.104:8096      # Jellyfin: should respond
curl -I http://192.168.0.104:8989      # Sonarr: should respond
curl -I http://192.168.0.104:8191      # FlareSolverr: should fail
```

From a Tailscale device:

```bash
curl -I http://yesod:8096
curl -I http://yesod:8989
```

From a phone on cellular with Tailscale **off**:

```bash
curl -I http://<public-ip>:8096        # should time out
curl -I http://<public-ip>:8989        # should time out
nc -vz <public-ip> 50430               # only if the router forwards it
nc -vz <public-ip> 2234                # only if the router forwards it
```

## Router

- Forward only `50430/tcp+udp` (Deluge) and `2234/tcp` (Nicotine+) to
  `192.168.0.104`.
- Remove any forwards for
  `22, 53, 80, 443, 8080, 8083, 8096, 8112, 8191, 8443, 8989, 9696, 13378, 19999`.
- `41641/udp` is allowed through UFW for Tailscale direct connections. A
  router forward is optional; Tailscale NAT traversal usually works without
  one.
- UPnP can stay for Deluge and Nicotine+; UFW still blocks everything except
  the allowed ports.
- Nicotine+ currently uses UPnP (`upnp = True`) and binds
  `192.168.0.104:2234`, so a static `2234/tcp` forward is still recommended for
  inbound peers. Outgoing downloads work without it.
- Because Nicotine+ binds the LAN address, Tailscale clients cannot reach
  `2234/tcp` directly. Add a Tailscale-side relay only if that is needed; the
  firewall itself allows Tailscale to every port.

## Rollback

```bash
sudo systemctl disable --now docker-lan-tailnet-only.service
sudo iptables -F DOCKER-USER
sudo ufw --force disable
sudo cp -a /root/firewall-backup-yesod-<timestamp>/ufw/. /etc/ufw/
sudo cp -a /root/firewall-backup-yesod-<timestamp>/default-ufw /etc/default/ufw
# Only if UFW was enabled before the script ran:
# sudo ufw --force enable
sudo rm -f /etc/ssh/sshd_config.d/99-yesod-hardening.conf
sudo systemctl reload ssh
```

If you only need the firewall off, `sudo ufw --force disable` is enough; the
copy restores previously configured UFW rules and policy files.

Restore the app files from `/root/firewall-backup-yesod-<timestamp>/`:

```bash
sudo systemctl stop sonarr
sudo cp -a /root/firewall-backup-yesod-<timestamp>/sonarr-config.xml \
  /var/lib/sonarr/config.xml
sudo systemctl start sonarr

sudo cp -a /root/firewall-backup-yesod-<timestamp>/flaresolverr-compose.yml \
  /home/hoelk/docker/prowlarr/docker-compose.yml
(cd /home/hoelk/docker/prowlarr && sudo docker compose up -d flaresolverr)

sudo systemctl stop deluged
sudo cp -a /root/firewall-backup-yesod-<timestamp>/deluge-core.conf \
  /var/lib/deluged/config/core.conf
sudo systemctl start deluged
```

Re-enable Avahi/CUPS browsing only if needed:

```bash
sudo systemctl enable --now avahi-daemon.socket avahi-daemon.service cups-browsed.service
```

`/root/firewall-backup-yesod-<timestamp>/service-states.txt` records the state
before the script ran.

## Follow-ups (not changed by the script)

- **Netdata has no authentication** and is reachable from LAN and Tailscale.
  Bind it to `100.75.203.27` or localhost if that is not acceptable.
- **Pi-hole's web password is in plaintext** in
  `/home/hoelk/docker/piehole/docker-compose.yml`. Move it to a `.env` file
  with `chmod 600`.
- **Deluge Web** uses a non-default password, but Sonarr's Deluge download
  client stores the same credential. If you rotate it, update Sonarr too.
- **FlareSolverr still has no application auth.** It is localhost-only now;
  keep it that way.
- **Docker-published ports still bind `0.0.0.0`.** The `DOCKER-USER` chain is
  what blocks WAN. Host-networking containers are covered by UFW instead.
- **Public SSH will stop working for new connections.** Keep an existing
  session open and verify a new LAN/Tailscale session before closing it.
