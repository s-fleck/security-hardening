#!/usr/bin/env bash
#
# Firewall lockdown for a single host.
#
# Policy:
#   LAN + Tailscale + Docker networks -> all services
#   Public internet                  -> only the peer ports listed below
#   Everything else                  -> deny
#
# Optional host-level hardening (off by default):
#   SSH keys-only, Avahi/CUPS browsing off, Sonarr auth on,
#   FlareSolverr bound to localhost.
#
# This script is intentionally self-contained. To add another host:
#   1. cp -r hosts/ushas hosts/<name>
#   2. Edit only the HOST CONFIG block below.
#   3. Run tests/lint.sh and diff the two host scripts.
#
# Run:
#   sudo hosts/<name>/firewall-lockdown.sh
#
# Rollback:
#   sudo systemctl disable --now docker-lan-tailnet-only.service
#   sudo iptables -F DOCKER-USER
#   sudo ufw --force disable
#   sudo cp -a /root/firewall-backup-<host>-<timestamp>/ufw/. /etc/ufw/
#   sudo cp -a /root/firewall-backup-<host>-<timestamp>/default-ufw /etc/default/ufw
#   # If UFW was enabled before: sudo ufw --force enable
#   Restore app configuration from /root/firewall-backup-<host>-<timestamp>/.
#
set -euo pipefail

# ===========================================================================
# BEGIN HOST CONFIG
# Edit this block per host; keep the rest of the script identical.
# ===========================================================================
HOST_NAME="yesod"

# Interfaces and private networks
TS_IF="tailscale0"
LAN_CIDR="192.168.0.0/24"
TS_CIDR="100.64.0.0/10"
DOCKER_CIDR="172.16.0.0/12"

# Host addresses used by the local verification checks
LAN_IP="192.168.0.104"
TS_IP="100.75.203.27"

# Public inbound ports (peer-to-peer services that must accept internet peers)
TORRENT_PORT="50430"
NICOTINE_PORT="2234"
TS_PORT="41641"

# Deluge: pin random_port=False and listen_ports=(TORRENT_PORT, TORRENT_PORT)
DELUGE_PIN="true"
DELUGE_USER="debian-deluged"
DELUGE_HOME="/var/lib/deluged"
DELUGE_SERVICE="deluged"
DELUGE_CFG="${DELUGE_HOME}/config"

# Optional app hardening. Keep these "false" unless the host needs them.
SSH_KEY_ONLY="true"
SSH_SERVICE="ssh"
SSH_ADMIN_USER="hoelk"
SSH_ADMIN_HOME="/home/hoelk"

DISABLE_LAN_ADVERTISING="true"

SONARR_AUTH_ENABLE="true"
SONARR_SERVICE="sonarr"
SONARR_CONFIG="/var/lib/sonarr/config.xml"

FLARESOLVERR_LOCALHOST="true"
FLARESOLVERR_SERVICE="flaresolverr"
FLARESOLVERR_PORT="8191"
FLARESOLVERR_COMPOSE="/home/hoelk/docker/prowlarr/docker-compose.yml"

# Service URLs checked from the host after applying the rules.
# Format: "url|label"
CHECK_URLS=(
  "http://${LAN_IP}:8989/|Sonarr via LAN IP"
  "http://${TS_IP}:8989/|Sonarr via Tailscale IP"
  "http://${LAN_IP}:8096/|Jellyfin via LAN IP"
  "http://${TS_IP}:8096/|Jellyfin via Tailscale IP"
  "http://${LAN_IP}:8080/|Gonic via LAN IP"
  "http://${TS_IP}:8080/|Gonic via Tailscale IP"
  "http://${LAN_IP}:80/|Pi-hole via LAN IP"
  "http://${TS_IP}:80/|Pi-hole via Tailscale IP"
  "http://${LAN_IP}:13378/|Audiobookshelf via LAN IP"
  "http://${TS_IP}:13378/|Audiobookshelf via Tailscale IP"
  "http://${LAN_IP}:8083/|Calibre-Web via LAN IP"
  "http://${TS_IP}:8083/|Calibre-Web via Tailscale IP"
  "http://${LAN_IP}:9696/|Prowlarr via LAN IP"
  "http://${TS_IP}:9696/|Prowlarr via Tailscale IP"
  "http://${LAN_IP}:8112/|Deluge Web via LAN IP"
  "http://${TS_IP}:8112/|Deluge Web via Tailscale IP"
)

# Ports that a simulated public source must NOT reach.
PUBLIC_BLOCK_TEST_PORTS=(22 53 80 443 8080 8083 8096 8112 8191 8443 8989 9696 13378 19999)

# Router guidance printed at the end.
PUBLIC_PORT_FORWARDS=("${TORRENT_PORT}" "${NICOTINE_PORT}")
PRIVATE_PORTS_TO_CLOSE="22 53 80 443 8080 8083 8096 8112 8191 8443 8989 9696 13378 19999"
VERIFY_LAN_URL="http://${LAN_IP}:8096"
VERIFY_TS_URL="http://${HOST_NAME}:8096"
VERIFY_PUBLIC_PORT="8096"
# ===========================================================================
# END HOST CONFIG
# ===========================================================================

if [[ ${EUID} -ne 0 ]]; then
  echo "Run as root: sudo $0" >&2
  exit 1
fi

DELUGE_UID="$(id -u "${DELUGE_USER}" 2>/dev/null || true)"
if [[ -n "${DELUGE_UID}" ]]; then
  DELUGE_RUNTIME_DIR="/run/user/${DELUGE_UID}"
else
  DELUGE_RUNTIME_DIR=""
fi
SSH_DROPIN="/etc/ssh/sshd_config.d/99-${HOST_NAME}-hardening.conf"

STAMP="$(date +%Y%m%d-%H%M%S)"
LOG="/tmp/opencode/firewall-lockdown-${HOST_NAME}-${STAMP}.log"
BACKUP_DIR="/root/firewall-backup-${HOST_NAME}-${STAMP}"
mkdir -p /tmp/opencode "$BACKUP_DIR"
chmod 0755 /tmp/opencode
chmod 0700 "$BACKUP_DIR"

exec > >(tee -a "$LOG") 2>&1

echo "=== ${HOST_NAME} firewall lockdown: ${STAMP} ==="
echo "Log:     ${LOG}"
echo "Backups: ${BACKUP_DIR}"
echo

# ---------------------------------------------------------------------------
# Safety net: only enable UFW on exit if the full allow-list was installed.
# If we fail earlier, leave UFW as it was (currently disabled) rather than
# enabling a default-deny firewall with partial rules and locking you out.
# ---------------------------------------------------------------------------
UFW_RULES_READY=0
DOCKER_POLICY_FAILED=0
ensure_firewall_on() {
  if [[ ${UFW_RULES_READY} -eq 1 ]] && ! ufw status 2>/dev/null | grep -q '^Status: active'; then
    echo "WARNING: UFW is not active at exit; enabling with the full rule set."
    ufw --force enable >/dev/null 2>&1 || true
  fi
}
trap ensure_firewall_on EXIT

# ---------------------------------------------------------------------------
# Audit current state
# ---------------------------------------------------------------------------
echo "--- BEFORE: ufw ---"
ufw status verbose 2>&1 || true
grep -E '^ENABLED=' /etc/ufw/ufw.conf 2>/dev/null || true
echo
echo "--- BEFORE: DOCKER-USER ---"
iptables -S DOCKER-USER 2>/dev/null || echo "(chain missing)"
echo
echo "--- BEFORE: published docker ports ---"
docker ps --format 'table {{.Names}}\t{{.Ports}}' 2>/dev/null || true
echo

# ---------------------------------------------------------------------------
# Backups
# ---------------------------------------------------------------------------
cp -a /etc/ufw "${BACKUP_DIR}/ufw"
cp -a /etc/default/ufw "${BACKUP_DIR}/default-ufw"
iptables-save > "${BACKUP_DIR}/iptables.v4"
ip6tables-save > "${BACKUP_DIR}/iptables.v6" 2>/dev/null || true
docker ps -a --format '{{.Names}}' > "${BACKUP_DIR}/docker-containers.txt" 2>/dev/null || true

if [[ -f "${DELUGE_CFG}/core.conf" ]]; then
  cp -a "${DELUGE_CFG}/core.conf" "${BACKUP_DIR}/deluge-core.conf"
fi

if [[ "${SSH_KEY_ONLY}" == "true" && -d /etc/ssh/sshd_config.d ]]; then
  cp -a /etc/ssh/sshd_config.d "${BACKUP_DIR}/sshd_config.d"
fi

if [[ "${SONARR_AUTH_ENABLE}" == "true" && -f "${SONARR_CONFIG}" ]]; then
  cp -a "${SONARR_CONFIG}" "${BACKUP_DIR}/sonarr-config.xml"
fi

if [[ "${FLARESOLVERR_LOCALHOST}" == "true" && -f "${FLARESOLVERR_COMPOSE}" ]]; then
  cp -a "${FLARESOLVERR_COMPOSE}" "${BACKUP_DIR}/flaresolverr-compose.yml"
fi

if [[ "${DISABLE_LAN_ADVERTISING}" == "true" ]]; then
  {
    for unit in avahi-daemon.service avahi-daemon.socket cups-browsed.service; do
      enabled="$(systemctl is-enabled "$unit" 2>/dev/null || true)"
      active="$(systemctl is-active "$unit" 2>/dev/null || true)"
      printf '%s %s %s\n' "$unit" "${enabled:-unknown}" "${active:-unknown}"
    done
  } > "${BACKUP_DIR}/service-states.txt"
fi

echo "Backups written to ${BACKUP_DIR}"

# ---------------------------------------------------------------------------
# Optional: SSH keys-only authentication
# ---------------------------------------------------------------------------
if [[ "${SSH_KEY_ONLY}" == "true" ]]; then
  echo
  echo "--- SSH: keys-only authentication ---"
  if ! ssh-keygen -l -f "${SSH_ADMIN_HOME}/.ssh/authorized_keys" >/dev/null 2>&1; then
    echo "ERROR: no usable SSH public key found for ${SSH_ADMIN_USER} in ${SSH_ADMIN_HOME}/.ssh/authorized_keys."
    echo "       Refusing to disable password authentication without a key."
    exit 1
  fi

  install -d -m 0755 /etc/ssh/sshd_config.d
  cat > "${SSH_DROPIN}" <<EOF
# Managed by hosts/${HOST_NAME}/firewall-lockdown.sh
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
PermitRootLogin no
EOF
  chmod 0644 "${SSH_DROPIN}"

  if ! sshd -t; then
    echo "ERROR: sshd configuration test failed; removing ${SSH_DROPIN}"
    rm -f "${SSH_DROPIN}"
    exit 1
  fi

  if systemctl reload "${SSH_SERVICE}" 2>/dev/null; then
    echo "SSH reloaded."
  else
    systemctl restart "${SSH_SERVICE}" 2>/dev/null || true
  fi

  if ! systemctl is-active --quiet "${SSH_SERVICE}" \
      && ! systemctl is-active --quiet "${SSH_SERVICE}.socket"; then
    echo "ERROR: ${SSH_SERVICE} is not active after reload; aborting before firewall changes."
    exit 1
  fi

  sshd_effective="$(sshd -T 2>/dev/null || true)"
  if ! grep -qi '^passwordauthentication no$' <<<"${sshd_effective}" \
      || ! grep -qi '^kbdinteractiveauthentication no$' <<<"${sshd_effective}" \
      || ! grep -qi '^pubkeyauthentication yes$' <<<"${sshd_effective}" \
      || ! grep -qi '^permitrootlogin no$' <<<"${sshd_effective}"; then
    echo "ERROR: sshd effective settings are not keys-only; check the Include directive."
    exit 1
  fi
  echo "OK: sshd reports keys-only authentication."
fi

# ---------------------------------------------------------------------------
# Optional: disable LAN service advertising
# ---------------------------------------------------------------------------
if [[ "${DISABLE_LAN_ADVERTISING}" == "true" ]]; then
  echo
  echo "--- Disabling Avahi/mDNS and CUPS browsing ---"
  for unit in avahi-daemon.socket avahi-daemon.service cups-browsed.service; do
    systemctl disable --now "$unit" 2>/dev/null || true
    printf '%-28s %s\n' "$unit" "$(systemctl is-active "$unit" 2>/dev/null || true)"
  done
fi

# ---------------------------------------------------------------------------
# Optional: Sonarr requires authentication even for "local" addresses
# ---------------------------------------------------------------------------
if [[ "${SONARR_AUTH_ENABLE}" == "true" ]]; then
  echo
  echo "--- Sonarr: requiring authentication ---"
  if [[ ! -f "${SONARR_CONFIG}" ]]; then
    echo "WARNING: ${SONARR_CONFIG} not found; skipping Sonarr auth."
  elif grep -q '<AuthenticationRequired>Enabled</AuthenticationRequired>' "${SONARR_CONFIG}"; then
    echo "Sonarr already requires authentication."
  else
    systemctl stop "${SONARR_SERVICE}" 2>/dev/null || true
    if systemctl is-active --quiet "${SONARR_SERVICE}"; then
      echo "ERROR: ${SONARR_SERVICE} is still active; not editing ${SONARR_CONFIG}."
      exit 1
    fi
    if python3 - "${SONARR_CONFIG}" <<'PY'
import sys

path = sys.argv[1]
with open(path, encoding="utf-8") as handle:
    text = handle.read()

start_tag = "<AuthenticationRequired>"
end_tag = "</AuthenticationRequired>"
start = text.find(start_tag)
if start < 0:
    raise SystemExit(f"{path}: {start_tag} not found")
end = text.find(end_tag, start)
if end < 0:
    raise SystemExit(f"{path}: {end_tag} not found")

text = text[:start] + start_tag + "Enabled" + text[end:]
with open(path, "w", encoding="utf-8") as handle:
    handle.write(text)
PY
    then
      if ! chown --reference="${BACKUP_DIR}/sonarr-config.xml" "${SONARR_CONFIG}"; then
        echo "WARNING: could not restore ownership of ${SONARR_CONFIG}; Sonarr may not be able to read it."
      fi
      systemctl start "${SONARR_SERVICE}" 2>/dev/null || systemctl restart "${SONARR_SERVICE}" 2>/dev/null || true
      sleep 2
      if systemctl is-active --quiet "${SONARR_SERVICE}"; then
        echo "OK: Sonarr restarted with authentication enabled."
      else
        echo "WARNING: Sonarr is not active; check its log."
      fi
    else
      echo "ERROR: could not update ${SONARR_CONFIG}; restarting Sonarr."
      systemctl start "${SONARR_SERVICE}" 2>/dev/null || true
      exit 1
    fi
  fi
fi

# ---------------------------------------------------------------------------
# Optional: FlareSolverr has no auth; bind its host port to localhost only
# ---------------------------------------------------------------------------
if [[ "${FLARESOLVERR_LOCALHOST}" == "true" ]]; then
  echo
  echo "--- FlareSolverr: localhost-only host port ---"
  if [[ ! -f "${FLARESOLVERR_COMPOSE}" ]]; then
    echo "WARNING: ${FLARESOLVERR_COMPOSE} not found; skipping FlareSolverr bind."
  else
    flare_action=""
    if ! flare_action="$(python3 - "${FLARESOLVERR_COMPOSE}" "${FLARESOLVERR_PORT}" <<'PY'
import re
import sys

path, port = sys.argv[1], sys.argv[2]
with open(path, encoding="utf-8") as handle:
    text = handle.read()

pattern = re.compile(
    r'^(?P<prefix>[ \t]*-[ \t]*")(?P<mapping>[^"]*:' + re.escape(port) + r')"',
    re.MULTILINE,
)
match = pattern.search(text)
if match is None:
    raise SystemExit(f"{path}: no quoted port mapping ending in :{port} found")

mapping = match.group("mapping")
if mapping.startswith("127.0.0.1:"):
    print("unchanged")
    raise SystemExit(0)

if mapping.startswith("0.0.0.0:"):
    mapping = "127.0.0.1:" + mapping[len("0.0.0.0:"):]
elif mapping.startswith("[::]:"):
    mapping = "127.0.0.1:" + mapping[len("[::]:"):]
else:
    mapping = "127.0.0.1:" + mapping

text = text[:match.start("mapping")] + mapping + text[match.end("mapping"):]
with open(path, "w", encoding="utf-8") as handle:
    handle.write(text)
print("changed")
PY
    )"; then
      echo "WARNING: could not update the FlareSolverr port mapping."
    else
      if [[ "${flare_action}" == "unchanged" ]]; then
        echo "FlareSolverr mapping is already localhost-only."
      elif [[ "${flare_action}" == "changed" ]]; then
        chown --reference="${BACKUP_DIR}/flaresolverr-compose.yml" "${FLARESOLVERR_COMPOSE}" 2>/dev/null || true
      else
        echo "WARNING: unexpected FlareSolverr update result; not recreating the container."
        flare_action=""
      fi
      if [[ -n "${flare_action}" ]]; then
        if (cd "$(dirname "${FLARESOLVERR_COMPOSE}")" \
            && docker compose config --quiet \
            && docker compose up -d "${FLARESOLVERR_SERVICE}"); then
          echo "OK: FlareSolverr is running with a localhost-only port."
        else
          echo "WARNING: FlareSolverr compose update failed; check docker compose output."
        fi
      fi
    fi
  fi
fi

# ---------------------------------------------------------------------------
# 0. Pin Deluge to a stable listen port.
#    Deluge may be configured with random_port=True, so without this the
#    torrent port changes on every restart and the firewall rule stops matching.
# ---------------------------------------------------------------------------
deluge_is_pinned() {
  local core="${DELUGE_CFG}/core.conf"
  [[ -f "${core}" ]] || return 1
  python3 - "${core}" "${TORRENT_PORT}" <<'PY'
import json
import sys

path, port = sys.argv[1], int(sys.argv[2])
try:
    with open(path, encoding="utf-8") as handle:
        config = json.load(handle)
except Exception as exc:
    print(f"Could not read {path}: {exc}", file=sys.stderr)
    raise SystemExit(1)

if config.get("random_port") is False and config.get("listen_ports") == [port, port]:
    raise SystemExit(0)

print(f"{path}: random_port={config.get('random_port')} listen_ports={config.get('listen_ports')}")
raise SystemExit(1)
PY
}

pin_deluge_config() {
  local core="${DELUGE_CFG}/core.conf"
  if [[ ! -f "${core}" ]]; then
    echo "WARNING: ${core} not found; cannot pin Deluge."
    return 1
  fi

  echo "Stopping ${DELUGE_SERVICE} to edit ${core}..."
  systemctl stop "${DELUGE_SERVICE}" 2>/dev/null || true
  if systemctl is-active --quiet "${DELUGE_SERVICE}"; then
    echo "ERROR: ${DELUGE_SERVICE} is still active; not editing ${core}."
    return 1
  fi

  if python3 - "${core}" "${TORRENT_PORT}" <<'PY'
import json
import sys

path, port = sys.argv[1], int(sys.argv[2])
with open(path, encoding="utf-8") as handle:
    config = json.load(handle)

changed = False
if config.get("random_port") is not False:
    config["random_port"] = False
    changed = True
if config.get("listen_ports") != [port, port]:
    config["listen_ports"] = [port, port]
    changed = True

if changed:
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(config, handle, indent=2, sort_keys=True)
        handle.write("\n")
    print(f"Updated {path}: random_port=False listen_ports=[{port},{port}]")
else:
    print(f"{path} already has random_port=False listen_ports=[{port},{port}]")
PY
  then
    systemctl start "${DELUGE_SERVICE}" 2>/dev/null || true
    sleep 3
    return 0
  fi

  echo "WARNING: failed to edit ${core}; restarting ${DELUGE_SERVICE}."
  systemctl start "${DELUGE_SERVICE}" 2>/dev/null || true
  return 1
}

echo
echo "--- Deluge: pinning listen port to ${TORRENT_PORT} ---"
if [[ "${DELUGE_PIN}" != "true" ]]; then
  echo "SKIP: DELUGE_PIN is not true; Deluge may use a random port."
elif [[ -z "${DELUGE_UID}" || ! -d "${DELUGE_CFG}" ]]; then
  echo "WARNING: user ${DELUGE_USER} or ${DELUGE_CFG} not found; Deluge port may randomize."
else
  if command -v deluge-console >/dev/null 2>&1; then
    deluge_console() {
      local env_args=(HOME="${DELUGE_HOME}")
      if [[ -n "${DELUGE_RUNTIME_DIR}" && -d "${DELUGE_RUNTIME_DIR}" ]]; then
        env_args+=(XDG_RUNTIME_DIR="${DELUGE_RUNTIME_DIR}")
      fi
      runuser -u "${DELUGE_USER}" -- env "${env_args[@]}" \
        timeout 10 deluge-console -c "${DELUGE_CFG}" "$@"
    }

    if deluge_console "config --set random_port False" 2>&1; then
      deluge_console "config --set listen_ports (${TORRENT_PORT}, ${TORRENT_PORT})" 2>&1 || true
      sleep 2
      echo "Deluge values now:"
      deluge_console "config random_port listen_ports" 2>&1 || true
    else
      echo "WARNING: could not reach the Deluge daemon via deluge-console."
    fi
  else
    echo "WARNING: deluge-console not found; using a direct config edit."
  fi

  if ! deluge_is_pinned; then
    echo "Deluge config is not pinned; trying a direct edit of ${DELUGE_CFG}/core.conf..."
    pin_deluge_config || true
  fi

  if ! ss -ltnup 2>/dev/null | grep -qE ":${TORRENT_PORT}[[:space:]]"; then
    echo "Deluge is not listening on ${TORRENT_PORT}; restarting ${DELUGE_SERVICE}..."
    systemctl restart "${DELUGE_SERVICE}" || true
    sleep 3
  fi

  if deluge_is_pinned && ss -ltnup 2>/dev/null | grep -qE ":${TORRENT_PORT}[[:space:]]"; then
    echo "OK: Deluge is pinned and listening on ${TORRENT_PORT}."
  else
    echo "WARNING: Deluge is not pinned or not listening on ${TORRENT_PORT}; check /var/log/deluged/daemon.log."
    echo "         Pin it manually: deluge-console \"config --set random_port False\""
    echo "                         deluge-console \"config --set listen_ports (${TORRENT_PORT}, ${TORRENT_PORT})\""
  fi
fi

# ---------------------------------------------------------------------------
# 1. Docker: restrict published ports to LAN + Tailscale + Docker networks.
#    Install this before enabling UFW so enabling the firewall does not open
#    a short window where Docker-published ports are still reachable.
# ---------------------------------------------------------------------------
echo
echo "--- Installing Docker published-port policy ---"
cat > /usr/local/sbin/docker-lan-tailnet-only.sh <<EOS
#!/usr/bin/env bash
set -euo pipefail

# Generated from the host config block; do not edit by hand.
LAN_CIDR="${LAN_CIDR}"
DOCKER_CIDR="${DOCKER_CIDR}"
TS_IF="${TS_IF}"
TS_CIDR="${TS_CIDR}"
EOS

cat >> /usr/local/sbin/docker-lan-tailnet-only.sh <<'EOS'

# Docker creates DOCKER-USER when the daemon starts. Wait for it.
for _ in $(seq 1 30); do
  if iptables -S DOCKER-USER >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

if ! iptables -S DOCKER-USER >/dev/null 2>&1; then
  echo "ERROR: DOCKER-USER chain not found; is Docker running?" >&2
  exit 1
fi

iptables -F DOCKER-USER
# Allow return traffic for connections initiated from the host/containers, but
# not pre-existing inbound public connections to Docker-published ports.
iptables -A DOCKER-USER -m conntrack --ctstate RELATED -j RETURN
iptables -A DOCKER-USER -m conntrack --ctstate ESTABLISHED --ctdir REPLY -j RETURN
iptables -A DOCKER-USER -i lo -j RETURN
iptables -A DOCKER-USER -s 127.0.0.0/8 -j RETURN
iptables -A DOCKER-USER -i "${TS_IF}" -j RETURN
iptables -A DOCKER-USER -s "${TS_CIDR}" -j RETURN
iptables -A DOCKER-USER -s "${LAN_CIDR}" -j RETURN
iptables -A DOCKER-USER -s "${DOCKER_CIDR}" -j RETURN
iptables -A DOCKER-USER -j DROP

# Make sure Docker's filter is evaluated before UFW's FORWARD chains.
while iptables -D FORWARD -j DOCKER-USER 2>/dev/null; do :; done
iptables -I FORWARD 1 -j DOCKER-USER

# IPv6 only if Docker created the chain (Docker IPv6 is usually off).
if ip6tables -S DOCKER-USER >/dev/null 2>&1; then
  ip6tables -F DOCKER-USER
  ip6tables -A DOCKER-USER -m conntrack --ctstate RELATED -j RETURN
  ip6tables -A DOCKER-USER -m conntrack --ctstate ESTABLISHED --ctdir REPLY -j RETURN
  ip6tables -A DOCKER-USER -i lo -j RETURN
  ip6tables -A DOCKER-USER -s ::1/128 -j RETURN
  ip6tables -A DOCKER-USER -i "${TS_IF}" -j RETURN
  ip6tables -A DOCKER-USER -j DROP

  while ip6tables -D FORWARD -j DOCKER-USER 2>/dev/null; do :; done
  ip6tables -I FORWARD 1 -j DOCKER-USER
fi
EOS
chmod 0755 /usr/local/sbin/docker-lan-tailnet-only.sh

cat > /etc/systemd/system/docker-lan-tailnet-only.service <<'EOS'
[Unit]
Description=Restrict Docker published ports to LAN and Tailscale
After=docker.service
Requires=docker.service
PartOf=docker.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/docker-lan-tailnet-only.sh
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOS

systemctl daemon-reload
systemctl enable docker-lan-tailnet-only.service >/dev/null
if ! systemctl restart docker-lan-tailnet-only.service; then
  echo "ERROR: docker-lan-tailnet-only.service failed; refusing to enable UFW while Docker-published ports may be public."
  exit 1
fi
echo "Docker rules applied:"
iptables -S DOCKER-USER || true

# ---------------------------------------------------------------------------
# 2. UFW
# ---------------------------------------------------------------------------
echo
echo "--- Applying UFW policy ---"
ufw --force reset
ufw default deny incoming
ufw default allow outgoing
ufw default deny routed
ufw logging low

ufw allow in on lo comment 'loopback'
ufw allow in on "${TS_IF}" comment 'Tailscale interface'
ufw allow from "${TS_CIDR}" comment 'Tailscale CGNAT range'

ufw allow from "${LAN_CIDR}" comment 'LAN'
ufw allow from "${DOCKER_CIDR}" comment 'Docker networks'

ufw allow "${TORRENT_PORT}/tcp" comment 'Deluge torrent (public)'
ufw allow "${TORRENT_PORT}/udp" comment 'Deluge torrent (public)'
ufw allow "${NICOTINE_PORT}/tcp" comment 'Nicotine+ Soulseek (public)'
ufw allow "${TS_PORT}/udp" comment 'Tailscale direct (public)'

UFW_RULES_READY=1
ufw --force enable
if ! ufw status 2>/dev/null | grep -q '^Status: active'; then
  echo "ERROR: UFW is not active after enable."
  exit 1
fi
echo "UFW enabled."
ufw status verbose

# UFW may reorder FORWARD jumps when it enables. Reassert the Docker filter so
# DOCKER-USER is evaluated first, then verify the jump is present.
echo
echo "--- Reasserting Docker policy after UFW enable ---"
docker_policy_ok=1
if ! /usr/local/sbin/docker-lan-tailnet-only.sh; then
  echo "WARNING: could not reassert Docker rules after enabling UFW."
  docker_policy_ok=0
fi
if ! iptables -C FORWARD -j DOCKER-USER 2>/dev/null; then
  echo "ERROR: Docker FORWARD jump is missing; Docker-published ports may be public."
  docker_policy_ok=0
fi
if ! iptables -C DOCKER-USER -j DROP 2>/dev/null; then
  echo "ERROR: DOCKER-USER DROP rule is missing; Docker-published ports may be public."
  docker_policy_ok=0
fi
if [[ ${docker_policy_ok} -eq 0 ]]; then
  DOCKER_POLICY_FAILED=1
fi

# ---------------------------------------------------------------------------
# 3. Verification
# ---------------------------------------------------------------------------
echo
echo "--- AFTER: ufw ---"
ufw status verbose
grep -E '^ENABLED=' /etc/ufw/ufw.conf 2>/dev/null || true
echo
echo "--- AFTER: DOCKER-USER ---"
iptables -S DOCKER-USER || true
echo
echo "--- docker-lan-tailnet-only.service ---"
systemctl is-enabled docker-lan-tailnet-only.service 2>&1 || true
systemctl is-active docker-lan-tailnet-only.service 2>&1 || true
echo
echo "--- Listening ports ---"
ss -tulpn | awk 'NR==1 || /LISTEN|UNCONN/'

echo
echo "--- Service listening checks (from the host) ---"
check_url() {
  local url="$1" name="$2"
  if curl -sS -m 3 -o /dev/null "$url"; then
    echo "OK   ${name} (${url})"
  else
    echo "FAIL ${name} (${url})"
  fi
}
for entry in "${CHECK_URLS[@]}"; do
  check_url "${entry%%|*}" "${entry#*|}"
done

if [[ "${SSH_KEY_ONLY}" == "true" ]]; then
  echo
  echo "--- SSH effective settings ---"
  sshd -T 2>/dev/null | grep -E '^(passwordauthentication|kbdinteractiveauthentication|pubkeyauthentication|permitrootlogin)\b' || true
fi

if [[ "${DISABLE_LAN_ADVERTISING}" == "true" ]]; then
  echo
  echo "--- Avahi / CUPS browsing state ---"
  for unit in avahi-daemon.service avahi-daemon.socket cups-browsed.service; do
    printf '%-28s %s\n' "$unit" "$(systemctl is-active "$unit" 2>/dev/null || true)"
  done
fi

if [[ "${FLARESOLVERR_LOCALHOST}" == "true" ]]; then
  echo
  echo "--- FlareSolverr bind (should be 127.0.0.1 only) ---"
  ss -tlnp 'sport = :'"${FLARESOLVERR_PORT}" 2>/dev/null || true
fi

if [[ "${SONARR_AUTH_ENABLE}" == "true" ]]; then
  echo
  echo "--- Sonarr authentication setting ---"
  grep -o '<AuthenticationRequired>[^<]*' "${SONARR_CONFIG}" 2>/dev/null || true
fi

echo
echo "--- Deluge peer listeners ---"
ss -lntup 2>/dev/null | grep -E ":${TORRENT_PORT}\b" || true
echo
echo "--- Nicotine listener ---"
ss -tlnp 2>/dev/null | grep -E ":${NICOTINE_PORT}\b" || true

# ---------------------------------------------------------------------------
# 4. Simulated public-source test (network namespace on a documentation range)
#    Verifies that a source outside LAN/Tailscale/Docker is blocked.
# ---------------------------------------------------------------------------
echo
echo "--- Simulated public-source test (203.0.113.0/24 -> host) ---"
public_block_test() (
  local ns="ufwtest$$"
  local veth="ufwv$$"
  local peer="ufwp$$"
  local rc=0

  cleanup_test() {
    ip netns del "$ns" 2>/dev/null || true
    ip link del "$veth" 2>/dev/null || true
  }

  if ! ip netns add "$ns" 2>/dev/null; then
    echo "SKIP: network namespaces unavailable"
    return 2
  fi
  trap cleanup_test EXIT

  if ! ip link add "$veth" type veth peer name "$peer" 2>/dev/null; then
    echo "SKIP: veth creation failed"
    cleanup_test
    trap - EXIT
    return 2
  fi

  ip link set "$peer" netns "$ns"
  ip addr add 203.0.113.1/24 dev "$veth"
  ip link set "$veth" up
  ip netns exec "$ns" ip addr add 203.0.113.2/24 dev "$peer"
  ip netns exec "$ns" ip link set "$peer" up
  ip netns exec "$ns" ip link set lo up
  ip netns exec "$ns" ip route add default via 203.0.113.1

  for p in "${PUBLIC_BLOCK_TEST_PORTS[@]}"; do
    if ip netns exec "$ns" timeout 3 bash -c "echo > /dev/tcp/203.0.113.1/$p" 2>/dev/null; then
      echo "FAIL: public source reached port ${p}"
      rc=1
    else
      echo "OK:   public source blocked from port ${p}"
    fi
  done

  cleanup_test
  trap - EXIT
  return "$rc"
)

rc=0
public_block_test || rc=$?
case "$rc" in
  0) echo "Public-source block test completed (see results above)." ;;
  2) echo "WARNING: public-source block test could not run; verify from a real public source." ;;
  *) echo "WARNING: public-source block test failed; review the rules above." ;;
esac

# ---------------------------------------------------------------------------
# 5. Summary
# ---------------------------------------------------------------------------
echo
echo "=== Done ==="
echo "Policy: LAN + Tailscale + Docker networks = full access;"
echo "        public = ${TORRENT_PORT}/tcp+udp (Deluge), ${NICOTINE_PORT}/tcp (Nicotine+), ${TS_PORT}/udp (Tailscale)."
if [[ "${SSH_KEY_ONLY}" == "true" ]]; then
  echo "SSH:    keys-only. Keep this session open; verify a new LAN/Tailscale session before closing it."
fi
if [[ "${DISABLE_LAN_ADVERTISING}" == "true" ]]; then
  echo "LAN:    Avahi/mDNS and CUPS browsing disabled."
fi
if [[ "${SONARR_AUTH_ENABLE}" == "true" ]]; then
  echo "Sonarr: authentication required for all addresses."
fi
if [[ "${FLARESOLVERR_LOCALHOST}" == "true" ]]; then
  echo "FlareSolverr: host port ${FLARESOLVERR_PORT} bound to 127.0.0.1."
fi
echo
echo "Verify from a real LAN device (no Tailscale):  ${VERIFY_LAN_URL}"
echo "Verify from a tailnet device:                  ${VERIFY_TS_URL}"
echo "Verify from a phone on cellular (Tailscale OFF): http://<your-public-ip>:${VERIFY_PUBLIC_PORT} should time out."
echo
echo "Router: only forward ${PUBLIC_PORT_FORWARDS[*]} to this host."
echo "        Remove any forwards for ${PRIVATE_PORTS_TO_CLOSE}."
echo "        UPnP can stay for the peer clients; UFW still blocks everything except the allowed ports."
echo
echo "Rollback:"
echo "  sudo systemctl disable --now docker-lan-tailnet-only.service"
echo "  sudo iptables -F DOCKER-USER"
echo "  sudo ufw --force disable"
echo "  sudo cp -a ${BACKUP_DIR}/ufw/. /etc/ufw/"
echo "  sudo cp -a ${BACKUP_DIR}/default-ufw /etc/default/ufw"
echo "  # If UFW was enabled before: sudo ufw --force enable"
if [[ "${DELUGE_PIN}" == "true" ]]; then
  echo "  Deluge: deluge-console \"config --set random_port True\""
fi
if [[ "${SSH_KEY_ONLY}" == "true" ]]; then
  echo "  SSH:    rm -f ${SSH_DROPIN} && sudo systemctl reload ${SSH_SERVICE}"
fi
if [[ "${DISABLE_LAN_ADVERTISING}" == "true" ]]; then
  echo "  Avahi/CUPS state: cat ${BACKUP_DIR}/service-states.txt"
fi
if [[ "${SONARR_AUTH_ENABLE}" == "true" ]]; then
  echo "  Sonarr: cp ${BACKUP_DIR}/sonarr-config.xml ${SONARR_CONFIG}"
fi
if [[ "${FLARESOLVERR_LOCALHOST}" == "true" ]]; then
  echo "  FlareSolverr: cp ${BACKUP_DIR}/flaresolverr-compose.yml ${FLARESOLVERR_COMPOSE}"
fi
echo "  Backups: ${BACKUP_DIR}"
echo
echo "Log saved to ${LOG}"

if [[ $rc -ne 0 || ${DOCKER_POLICY_FAILED} -ne 0 ]]; then
  echo
  echo "RESULT: firewall rules are applied, but verification failed:"
  if [[ ${DOCKER_POLICY_FAILED} -ne 0 ]]; then
    echo "  - Docker-published-port policy could not be verified."
  fi
  if [[ $rc -ne 0 ]]; then
    echo "  - public-source block test did not pass."
  fi
  exit 1
fi
