#!/usr/bin/env bash
#
# Diff the shared body of two host scripts, ignoring the HOST CONFIG block.
# This makes it obvious when a second host has drifted from the common logic.
#
# Usage: tests/diff-hosts.sh <host-a> <host-b>
# Example: tests/diff-hosts.sh ushas newserver
#
set -euo pipefail

cd "$(dirname "$0")/.."

if [[ $# -ne 2 ]]; then
  echo "usage: $0 <host-a> <host-b>" >&2
  exit 1
fi

for h in "$1" "$2"; do
  if [[ ! -f "hosts/${h}/firewall-lockdown.sh" ]]; then
    echo "no such host: ${h}" >&2
    exit 1
  fi
done

strip_config() {
  awk '
    /^# BEGIN HOST CONFIG$/ { skip = 1; next }
    /^# END HOST CONFIG$/   { skip = 0; next }
    !skip
  ' "hosts/$1/firewall-lockdown.sh"
}

diff -u \
  --label "hosts/$1 (body)" \
  --label "hosts/$2 (body)" \
  <(strip_config "$1") \
  <(strip_config "$2")
