#!/usr/bin/env bash
#
# Firewall lockdown for a single host.
#
# Policy:
#   LAN + Tailscale + Docker networks -> all services
#   Public internet                  -> only the peer ports listed below
#   Everything else                  -> deny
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
#   sudo ufw --force reset && sudo ufw disable
#   Backups are under /root/firewall-backup-<host>-<timestamp>/
#
set -euo pipefail

# ===========================================================================
# BEGIN HOST CONFIG
# Edit this block per host; keep the rest of the script identical.
# ===========================================================================
HOST_NAME="ushas"

# Interfaces and private networks
TS_IF="tailscale0"
LAN_CIDR="192.168.0.0/24"
TS_CIDR="100.64.0.0/10"
DOCKER_CIDR="172.16.0.0/12"

# Host addresses used by the local verification checks
LAN_IP="192.168.0.106"
TS_IP="100.64.233.120"

# Public inbound ports (peer-to-peer services that must accept internet peers)
TORRENT_PORT="50533"
NICOTINE_PORT="34632"
TS_PORT="41641"

# Deluge: pin random_port=False and listen_ports=(TORRENT_PORT, TORRENT_PORT)
DELUGE_PIN="true"
DELUGE_USER="hoelk"
DELUGE_HOME="/home/hoelk"
DELUGE_SERVICE="deluged"
DELUGE_CFG="${DELUGE_HOME}/.config/deluge"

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
)

# Ports that a simulated public source must NOT reach.
PUBLIC_BLOCK_TEST_PORTS=(22 8989 8112 19999 8080 8096 80)

# Router guidance printed at the end.
PUBLIC_PORT_FORWARDS=("${TORRENT_PORT}" "${NICOTINE_PORT}")
PRIVATE_PORTS_TO_CLOSE="22 80 443 8080 8096 8112 8191 8989 19999 9696"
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
DELUGE_RUNTIME_DIR="/run/user/${DELUGE_UID}"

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
iptables-save > "${BACKUP_DIR}/iptables.v4"
ip6tables-save > "${BACKUP_DIR}/iptables.v6" 2>/dev/null || true
docker ps -a --format '{{.Names}}' > "${BACKUP_DIR}/docker-containers.txt" 2>/dev/null || true
cp -a /var/lib/deluged/config/core.conf "${BACKUP_DIR}/deluge-core.conf" 2>/dev/null || true
echo "Backups written to ${BACKUP_DIR}"

# ---------------------------------------------------------------------------
# 0. Pin Deluge to a stable listen port.
#    Deluge may be configured with random_port=True, so without this the
#    torrent port changes on every restart and the firewall rule stops matching.
# ---------------------------------------------------------------------------
echo
echo "--- Deluge: pinning listen port to ${TORRENT_PORT} ---"
if [[ "${DELUGE_PIN}" != "true" ]]; then
  echo "SKIP: DELUGE_PIN is not true; Deluge may use a random port."
elif ! command -v deluge-console >/dev/null 2>&1; then
  echo "WARNING: deluge-console not found; Deluge port may randomize."
elif [[ -z "${DELUGE_UID}" || ! -d "${DELUGE_CFG}" ]]; then
  echo "WARNING: user ${DELUGE_USER} or ${DELUGE_CFG} not found; Deluge port may randomize."
else
  deluge_console() {
    runuser -u "${DELUGE_USER}" -- env HOME="${DELUGE_HOME}" \
      XDG_RUNTIME_DIR="${DELUGE_RUNTIME_DIR}" \
      timeout 10 deluge-console -c "${DELUGE_CFG}" "$@"
  }
  if deluge_console "config --set random_port False" 2>&1; then
    deluge_console "config --set listen_ports (${TORRENT_PORT}, ${TORRENT_PORT})" 2>&1 || true
    sleep 2
    echo "Deluge values now:"
    deluge_console "config random_port listen_ports" 2>&1 || true
    if ! ss -ltnup 2>/dev/null | grep -qE ":${TORRENT_PORT}[[:space:]]"; then
      echo "Deluge is not listening on ${TORRENT_PORT}; restarting ${DELUGE_SERVICE}..."
      systemctl restart "${DELUGE_SERVICE}" || true
      sleep 3
    fi
    if ss -ltnup 2>/dev/null | grep -qE ":${TORRENT_PORT}[[:space:]]"; then
      echo "OK: Deluge is listening on ${TORRENT_PORT}."
    else
      echo "WARNING: Deluge is not listening on ${TORRENT_PORT}; check /var/log/deluged/daemon.log."
    fi
  else
    echo "WARNING: could not reach the Deluge daemon."
    echo "         Pin it manually: deluge-console \"config --set random_port False\""
    echo "                         deluge-console \"config --set listen_ports (${TORRENT_PORT}, ${TORRENT_PORT})\""
  fi
fi

# ---------------------------------------------------------------------------
# 1. UFW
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
echo "UFW enabled."
ufw status verbose

# ---------------------------------------------------------------------------
# 2. Docker: restrict published ports to LAN + Tailscale + Docker networks.
#    UFW does not see Docker-published ports, so this is a separate chain.
# ---------------------------------------------------------------------------
echo
echo "--- Applying Docker published-port policy ---"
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

iptables -F DOCKER-USER
iptables -A DOCKER-USER -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
iptables -A DOCKER-USER -i lo -j RETURN
iptables -A DOCKER-USER -s 127.0.0.0/8 -j RETURN
iptables -A DOCKER-USER -i "${TS_IF}" -j RETURN
iptables -A DOCKER-USER -s "${TS_CIDR}" -j RETURN
iptables -A DOCKER-USER -s "${LAN_CIDR}" -j RETURN
iptables -A DOCKER-USER -s "${DOCKER_CIDR}" -j RETURN
iptables -A DOCKER-USER -j DROP

# IPv6 only if Docker created the chain (Docker IPv6 is usually off).
if ip6tables -S DOCKER-USER >/dev/null 2>&1; then
  ip6tables -F DOCKER-USER
  ip6tables -A DOCKER-USER -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
  ip6tables -A DOCKER-USER -i lo -j RETURN
  ip6tables -A DOCKER-USER -s ::1/128 -j RETURN
  ip6tables -A DOCKER-USER -i "${TS_IF}" -j RETURN
  ip6tables -A DOCKER-USER -j DROP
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
  echo "WARNING: docker-lan-tailnet-only.service failed; Docker-published ports may still be public."
fi
echo "Docker rules applied:"
iptables -S DOCKER-USER || true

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

# ---------------------------------------------------------------------------
# 4. Simulated public-source test (network namespace on a non-private subnet)
#    Verifies that a source outside LAN/Tailscale/Docker is blocked.
# ---------------------------------------------------------------------------
echo
echo "--- Simulated public-source test (10.99.99.0/24 -> host) ---"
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
    return 0
  fi
  trap cleanup_test EXIT

  if ! ip link add "$veth" type veth peer name "$peer" 2>/dev/null; then
    echo "SKIP: veth creation failed"
    cleanup_test
    trap - EXIT
    return 0
  fi

  ip link set "$peer" netns "$ns"
  ip addr add 10.99.99.1/24 dev "$veth"
  ip link set "$veth" up
  ip netns exec "$ns" ip addr add 10.99.99.2/24 dev "$peer"
  ip netns exec "$ns" ip link set "$peer" up
  ip netns exec "$ns" ip link set lo up
  ip netns exec "$ns" ip route add default via 10.99.99.1

  for p in "${PUBLIC_BLOCK_TEST_PORTS[@]}"; do
    if ip netns exec "$ns" timeout 3 bash -c "echo > /dev/tcp/10.99.99.1/$p" 2>/dev/null; then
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
if [[ $rc -eq 0 ]]; then
  echo "Public-source block test completed (see results above)."
else
  echo "WARNING: public-source block test failed; review the rules above."
fi

# ---------------------------------------------------------------------------
# 5. Summary
# ---------------------------------------------------------------------------
echo
echo "=== Done ==="
echo "Policy: LAN + Tailscale + Docker networks = full access;"
echo "        public = ${TORRENT_PORT}/tcp+udp (Deluge), ${NICOTINE_PORT}/tcp (Nicotine+), ${TS_PORT}/udp (Tailscale)."
echo
echo "Verify from a real LAN device (no Tailscale):  ${VERIFY_LAN_URL}"
echo "Verify from a tailnet device:                  ${VERIFY_TS_URL}"
echo "Verify from a phone on cellular (Tailscale OFF): http://<your-public-ip>:${VERIFY_PUBLIC_PORT} should time out."
echo
echo "Router: only forward ${PUBLIC_PORT_FORWARDS[*]} to this host."
echo "        Remove any forwards for ${PRIVATE_PORTS_TO_CLOSE}."
echo "        UPnP can stay for Deluge; UFW still blocks everything except the allowed ports."
echo
echo "Rollback:"
echo "  sudo systemctl disable --now docker-lan-tailnet-only.service"
echo "  sudo iptables -F DOCKER-USER"
echo "  sudo ufw --force reset && sudo ufw disable"
if [[ "${DELUGE_PIN}" == "true" ]]; then
  echo "  Deluge: deluge-console \"config --set random_port True\""
fi
echo "  Backups: ${BACKUP_DIR}"
echo
echo "Log saved to ${LOG}"
