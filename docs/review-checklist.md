# Review checklist for a host firewall script

Use this when adding a host or re-reviewing an existing one.

## 1. Automated checks

```bash
tests/lint.sh
tests/diff-hosts.sh ushas <new-host>   # must print nothing
```

Then review the config diff, which is the only expected difference:

```bash
diff -u hosts/ushas/firewall-lockdown.sh hosts/<new-host>/firewall-lockdown.sh
```

## 2. HOST CONFIG block

- [ ] `HOST_NAME` matches the directory and the actual machine.
- [ ] `LAN_CIDR` is the real LAN subnet, not a guess.
- [ ] `TS_CIDR` is still `100.64.0.0/10` (Tailscale CGNAT range).
- [ ] `DOCKER_CIDR` covers every Docker bridge network on that host.
- [ ] `LAN_IP` / `TS_IP` are the addresses actually configured.
- [ ] `CHECK_URLS` only lists services that exist and should be reachable.
- [ ] `PUBLIC_BLOCK_TEST_PORTS` includes every management/web UI port.

## 3. Public exposure

Every public port needs a written justification. For peer-to-peer services,
inbound must be reachable or the service degrades; for web UIs it must not be.

- [ ] `TORRENT_PORT` matches the client's pinned listen port.
- [ ] `NICOTINE_PORT` matches the client's configured port.
- [ ] `TS_PORT` is `41641/udp` unless Tailscale is configured otherwise.
- [ ] No management port (SSH, web UI, API, metrics) appears in the public
      allow list.
- [ ] `PUBLIC_PORT_FORWARDS` matches the public allow list.

## 4. UFW safety

- [ ] UFW is enabled only after the full allow-list is installed
      (`UFW_RULES_READY` guard).
- [ ] The exit trap cannot enable a half-configured default-deny firewall.
- [ ] SSH is reachable from LAN and Tailscale before the script ends.
- [ ] `ufw --force reset` is acceptable: it drops manual rules, and the script
      backs up `/etc/ufw` first.
- [ ] Defaults are `deny incoming`, `allow outgoing`, `deny routed`.

## 5. Docker coverage

Docker publishes ports through its own chains, bypassing UFW. Check that:

- [ ] Every `docker ps` published port is covered by the `DOCKER-USER` policy.
- [ ] The chain allows related and reply-direction established traffic,
      loopback, Tailscale, LAN, and Docker networks, then drops.
- [ ] The systemd unit is `WantedBy=multi-user.target` and `PartOf=docker.service`.
- [ ] The helper waits for Docker to create `DOCKER-USER` before writing.
- [ ] The IPv6 `DOCKER-USER` chain is flushed and default-dropped if Docker
      created it.
- [ ] Re-running the script or restarting Docker does not leave the chain empty.

## 6. Service-specific checks

- [ ] Deluge: `DELUGE_PIN=true` when the torrent port must be stable;
      `random_port=False` and `listen_ports=(TORRENT_PORT, TORRENT_PORT)` are
      applied; a restart fallback exists if the daemon does not rebind.
- [ ] Nicotine+: fixed listen port, UPnP disabled where possible, host
      networking if Flatpak.
- [ ] Tailscale: direct connections still work (`41641/udp` allowed); MagicDNS
      and `tailscale serve` are unaffected because they are tailnet-side.
- [ ] DNS: LAN clients can still reach Pi-hole on `53` (Docker rule covers it).

## 7. Optional app hardening

Only enable these flags when the host actually has the service and a backup
path exists:

- [ ] `SSH_KEY_ONLY`: the admin user has at least one usable key in
      `authorized_keys`; the drop-in passes `sshd -t`; `sshd -T` reports
      `passwordauthentication no`, `kbdinteractiveauthentication no`,
      `pubkeyauthentication yes`, and `permitrootlogin no`.
- [ ] `DISABLE_LAN_ADVERTISING`: the host has no printers or mDNS consumers
      that need Avahi/CUPS browsing.
- [ ] `SONARR_AUTH_ENABLE`: Sonarr is restarted after the config edit, and
      API-key integrations (for example Prowlarr) still work.
- [ ] `FLARESOLVERR_LOCALHOST`: the compose mapping is
      `127.0.0.1:<port>:<port>`; containers on the same Docker network can
      still reach the service by container name.
- [ ] Every enabled flag has a matching backup and rollback command in the
      host's `NOTES.md`.

## 8. Verification

- [ ] Local checks hit both the LAN IP and the Tailscale IP.
- [ ] The simulated public-source test runs from `203.0.113.0/24`, outside the
      allowed LAN/Tailscale/Docker ranges, and exits nonzero if namespaces are
      unavailable.
- [ ] The summary prints the correct router forwards and rollback steps.

## 9. Red flags

Reject or fix if you see:

- `ufw disable`, `DEFAULT_FORWARD_POLICY="ACCEPT"`, or `ufw default allow incoming`.
- A public allow for `22`, `53`, `80`, `443`, `8080`, `8083`, `8096`, `8112`,
  `8191`, `8443`, `8989`, `13378`, `19999`, or `9696`.
- `-j ACCEPT` before the final `DROP` in `DOCKER-USER` for a broad source.
- Allowing all `ESTABLISHED` traffic before the source checks; that keeps
  pre-existing public connections to Docker-published ports alive.
- Literal IPs, usernames, or interface names outside the `HOST CONFIG` block.
- A second host whose body differs from `ushas` without a documented reason.
- Rollback instructions that do not restore the previous firewall state.

## 10. Follow-ups

Record findings that remain out of scope for the script in the host's
`NOTES.md` (for example: services running as `docker` group members, plaintext
secrets, or unauthenticated admin UIs).
