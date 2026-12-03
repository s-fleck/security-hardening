# ushas firewall lockdown

## What was wrong

- `/etc/ufw/ufw.conf` had `ENABLED=no`. The `ufw.service` shows as "active
  (exited)", but the firewall was **not filtering anything**.
- Docker-published ports bypass UFW anyway through the `DOCKER` chain:
  Pi-hole `53/80/443`, Gonic `8080`, Jellyfin `8096/7359`, Flaresolverr `8191`,
  Prowlarr `9696`.
- Deluge had `random_port=True`; its listen port changed on every restart
  (currently `50533`).
- Nicotine+ is a Flatpak with a fixed listen port `34632/tcp` and UPnP off.

## Policy implemented

| Source | Access |
|---|---|
| LAN `192.168.0.0/24` | all services |
| Tailscale (`tailscale0` + `100.64.0.0/10`) | all services |
| Docker networks `172.16.0.0/12` | host services (container DNS etc.) |
| Public internet | only `50533/tcp+udp` (Deluge), `34632/tcp` (Nicotine+), `41641/udp` (Tailscale direct) |
| Everything else | deny |

## Before running

These host-specific assumptions cannot be verified from yesod:

```bash
systemctl status deluged --no-pager
readlink -f /home/hoelk/.config/deluge
ss -ltnp | grep -E ':(50533|34632)\b'
```

The script pins Deluge through `DELUGE_USER=hoelk`, `DELUGE_SERVICE=deluged`,
and `DELUGE_CFG=/home/hoelk/.config/deluge`. If `deluged` is a user unit or
runs as another user, adjust the `HOST CONFIG` block before running. The public
`NICOTINE_PORT=34632` must match Nicotine+'s configured listen port.

## Run

From the repo root:

```bash
sudo hosts/ushas/firewall-lockdown.sh
```

The script:

1. Backs up `/etc/ufw`, iptables, and Deluge's `core.conf` to
   `/root/firewall-backup-ushas-<timestamp>/`.
2. Pins Deluge to `50533` (`random_port=False`, `listen_ports=(50533,50533)`).
3. Resets and enables UFW with the rules above.
4. Installs `/usr/local/sbin/docker-lan-tailnet-only.sh` and the systemd unit
   `docker-lan-tailnet-only.service`, which restricts Docker-published ports
   to LAN/Tailscale/Docker and re-applies on Docker restarts and reboots.
5. Runs a simulated public-source test from a network namespace and prints the
   result.

The script is standalone, so it can also be copied to the host and run there.
Its log is written to `/tmp/opencode/firewall-lockdown-ushas-<timestamp>.log`.

## Verify

From a LAN device without Tailscale:

```bash
curl -I http://192.168.0.106:8096      # Jellyfin: should work
curl -I http://192.168.0.106:8989      # Sonarr: should work
```

From a Tailscale device:

```bash
curl -I http://ushas:8096
curl -I http://ushas:8989
```

From a phone on cellular with Tailscale **off** (public IP `81.217.182.201`):

```bash
curl -I http://81.217.182.201:8096     # should time out
curl -I http://81.217.182.201:8989     # should time out
```

Torrent / Nicotine ports (only if the router forwards them):

```bash
nc -vz 81.217.182.201 50533            # Deluge
nc -vz 81.217.182.201 34632            # Nicotine+
```

## Router

- Forward only `50533` (Deluge) and `34632` (Nicotine+) to `192.168.0.106`.
- Remove any forwards for `22, 53, 80, 443, 8080, 8096, 8112, 8191, 8989, 19999, 9696`.
- UPnP can stay for Deluge; UFW still blocks everything except the allowed ports.
- Nicotine+ has UPnP disabled, so it needs a static `34632/tcp` forward for
  incoming peers. Outgoing downloads work without it.

## Rollback

```bash
sudo systemctl disable --now docker-lan-tailnet-only.service
sudo iptables -F DOCKER-USER
sudo ufw --force disable
sudo cp -a /root/firewall-backup-ushas-<timestamp>/ufw/. /etc/ufw/
sudo cp -a /root/firewall-backup-ushas-<timestamp>/default-ufw /etc/default/ufw
# Only if UFW was enabled before the script ran:
# sudo ufw --force enable
deluge-console "config --set random_port True"
```

If you only need the firewall off, `sudo ufw --force disable` is enough; the
copy restores previously configured UFW rules and policy files. Restore the
rest from `/root/firewall-backup-ushas-<timestamp>/` if needed.

## Follow-ups (not changed by the script)

- **Netdata is in the `docker` group** and has no auth on `19999`. That is a
  root-equivalent path if netdata is compromised. Consider removing it from
  the group and using a read-only Docker socket proxy.
- **Sonarr** has `AuthenticationRequired=DisabledForLocalAddresses`, so LAN
  clients bypass login. Set it to `Enabled` in Settings > General > Security.
- **Pi-hole's web password is in plaintext** in
  `/home/hoelk/docker/piehole/docker-compose.yml`. Move it to a `.env` file
  with `chmod 600`.
- **Flaresolverr** has no auth. It is now LAN/Tailscale-only; keep it that way.
- **spotify-slsk bulk downloader** picks a random listen port. If you use it
  and need inbound peers, set a fixed `listen_port` in
  `~/.config/spotify-slsk/config.toml` and add a matching UFW allow.
