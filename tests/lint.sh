#!/usr/bin/env bash
#
# Lint every host firewall script in this repo.
#
# Checks:
#   - executable bit
#   - bash syntax
#   - presence of the required HOST CONFIG variables
#   - presence of the BEGIN/END HOST CONFIG markers
#   - shellcheck (if installed)
#
# Usage: tests/lint.sh
#
set -uo pipefail

cd "$(dirname "$0")/.."

fail=0
scripts=(hosts/*/firewall-lockdown.sh)

if [[ ! -e "${scripts[0]}" ]]; then
  echo "FAIL: no hosts/*/firewall-lockdown.sh found"
  exit 1
fi

required_vars=(
  HOST_NAME
  TS_IF LAN_CIDR TS_CIDR DOCKER_CIDR
  LAN_IP TS_IP
  TORRENT_PORT NICOTINE_PORT TS_PORT
  DELUGE_PIN DELUGE_USER DELUGE_HOME DELUGE_SERVICE DELUGE_CFG
  SSH_KEY_ONLY SSH_SERVICE SSH_ADMIN_USER SSH_ADMIN_HOME
  DISABLE_LAN_ADVERTISING
  SONARR_AUTH_ENABLE SONARR_SERVICE SONARR_CONFIG
  FLARESOLVERR_LOCALHOST FLARESOLVERR_SERVICE FLARESOLVERR_PORT FLARESOLVERR_COMPOSE
  CHECK_URLS PUBLIC_BLOCK_TEST_PORTS
  PUBLIC_PORT_FORWARDS PRIVATE_PORTS_TO_CLOSE
  VERIFY_LAN_URL VERIFY_TS_URL VERIFY_PUBLIC_PORT
)

for s in "${scripts[@]}"; do
  echo "== ${s}"

  if [[ ! -x "$s" ]]; then
    echo "FAIL: not executable (chmod +x)"
    fail=1
  fi

  if ! bash -n "$s"; then
    echo "FAIL: bash syntax error"
    fail=1
    continue
  fi

  grep -q '^# BEGIN HOST CONFIG$' "$s" || { echo "FAIL: missing '# BEGIN HOST CONFIG'"; fail=1; }
  grep -q '^# END HOST CONFIG$' "$s" || { echo "FAIL: missing '# END HOST CONFIG'"; fail=1; }

  for v in "${required_vars[@]}"; do
    if ! grep -qE "^${v}=" "$s"; then
      echo "FAIL: missing config variable ${v}"
      fail=1
    fi
  done

  if command -v shellcheck >/dev/null 2>&1; then
    if ! shellcheck -S warning "$s"; then
      fail=1
    fi
  else
    echo "SKIP: shellcheck not installed"
  fi
done

if [[ $fail -eq 0 ]]; then
  echo "All host scripts passed."
fi
exit "$fail"
