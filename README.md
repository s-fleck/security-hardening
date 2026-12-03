# security-hardening

Firewall hardening scripts for home servers. Each host gets one self-contained,
auditable script. The only intended difference between hosts is the
`HOST CONFIG` block at the top.

## Layout

```
hosts/<name>/firewall-lockdown.sh   one script per host (standalone)
hosts/<name>/NOTES.md               host-specific audit notes and follow-ups
docs/review-checklist.md            what to check when reviewing a host script
tests/lint.sh                       syntax + config + shellcheck
tests/diff-hosts.sh                 diff two hosts, ignoring HOST CONFIG
```

## Policy

| Source | Access |
|---|---|
| LAN | all services |
| Tailscale (`tailscale0` + `100.64.0.0/10`) | all services |
| Docker networks (`172.16.0.0/12`) | host services (container DNS etc.) |
| Public internet | only the peer ports in the host config |
| Everything else | deny |

Two enforcement layers, because UFW does not see Docker-published ports:

1. **UFW** for host services (SSH, Sonarr, Deluge web, Netdata, ...).
2. **`DOCKER-USER` chain** for container ports (Pi-hole, Jellyfin, Gonic,
   Flaresolverr, Prowlarr, ...). Installed by the script as
   `/usr/local/sbin/docker-lan-tailnet-only.sh` plus the systemd unit
   `docker-lan-tailnet-only.service`, so it is re-applied when Docker restarts
   and at boot.

## Hosts

| Host | OS | LAN | Tailscale | Public inbound |
|---|---|---|---|---|
| `ushas` | Ubuntu 26.04 | `192.168.0.106/24` | `100.64.233.120` | `50533/tcp+udp` (Deluge), `34632/tcp` (Nicotine+), `41641/udp` (Tailscale) |

See `hosts/ushas/NOTES.md` for the audit findings and open follow-ups.

## Run a host script

```bash
sudo hosts/ushas/firewall-lockdown.sh
```

The script:

1. Backs up `/etc/ufw`, iptables, and Deluge's config to
   `/root/firewall-backup-<host>-<timestamp>/`.
2. Pins Deluge to a fixed listen port (if `DELUGE_PIN=true`).
3. Resets and enables UFW with the policy above.
4. Installs the `DOCKER-USER` rules and their systemd unit.
5. Runs local reachability checks and a simulated public-source test.
6. Writes a log to `/tmp/opencode/firewall-lockdown-<host>-<timestamp>.log`.

UFW is only enabled after the full allow-list is installed. If the script
fails earlier, it leaves UFW in its previous state rather than enabling a
default-deny firewall with partial rules.

## Add a host

```bash
cp -r hosts/ushas hosts/newserver
$EDITOR hosts/newserver/firewall-lockdown.sh   # HOST CONFIG block only
$EDITOR hosts/newserver/NOTES.md               # audit notes for that host
chmod +x hosts/newserver/firewall-lockdown.sh
tests/lint.sh
tests/diff-hosts.sh ushas newserver            # should print nothing
```

Then review with `docs/review-checklist.md`.

## Verify after running

From a LAN device without Tailscale:

```bash
curl -I http://<lan-ip>:8096      # Jellyfin
curl -I http://<lan-ip>:8989      # Sonarr
```

From a Tailscale device:

```bash
curl -I http://<host>:8096
curl -I http://<host>:8989
```

From a phone on cellular with Tailscale **off**:

```bash
curl -I http://<public-ip>:8096   # should time out
curl -I http://<public-ip>:8989   # should time out
```

Router: forward only the host's public peer ports; remove forwards for
management and web UI ports.

## Rollback

```bash
sudo systemctl disable --now docker-lan-tailnet-only.service
sudo iptables -F DOCKER-USER
sudo ufw --force reset && sudo ufw disable
```

Restore host-specific state (for example Deluge's `random_port`) from the
backup directory printed by the script.
