#!/usr/bin/env bash
# HISTORICAL ONLY (U13 deleted the VM-direct client; tag
# vm-direct-last; legacy Pi installers superseded by the Ansible
# role): retained for reference, do not run.
# B3 Pi installer: deskgw release + provisioning + pairing. YIYANG runs sudo.
# Script-only from agent side; --dry-run prints steps, verifies checksum if given.
set -euo pipefail
DRY_RUN=0; ARCHIVE=""; SHA256=""; VERSION=""; RELAY_URL=""
while [ $# -gt 0 ]; do case "$1" in
  --dry-run) DRY_RUN=1; shift;;
  --archive) ARCHIVE="$2"; shift 2;;
  --sha256) SHA256="$2"; shift 2;;
  --version) VERSION="$2"; shift 2;;
  --relay-url) RELAY_URL="$2"; shift 2;;
  *) echo "unknown arg: $1" >&2; exit 2;; esac; done
run(){ if [ "$DRY_RUN" = 1 ]; then printf 'DRY: %s\n' "$*"; else "$@"; fi; }
# Relay URL tailnet pin (mirrors deskgw validate_relay_url): FQDN *.ts.net or tailnet/loopback IP
case "$RELAY_URL" in
  http://*.ts.net:*|https://*.ts.net:*|http://100.*:*|https://100.*:*|http://127.0.0.1:*|https://127.0.0.1:*) ;;
  *) echo "--relay-url required: http://<host>.<tailnet>.ts.net:58790 or tailnet IP" >&2; exit 2;; esac
case "$VERSION" in *[!A-Za-z0-9._-]*|.*|"") echo "bad/missing --version" >&2; exit 2;; esac
case "$SHA256" in *[!0-9a-f]*|"") echo "--sha256 must be 64 lowercase hex" >&2; exit 2;; esac
[ "${#SHA256}" = 64 ] || { echo "--sha256 must be 64 lowercase hex" >&2; exit 2; }
if [ -n "$ARCHIVE" ]; then
  [ -f "$ARCHIVE" ] || { echo "archive not found: $ARCHIVE" >&2; exit 1; }
  ACTUAL=$(sha256sum "$ARCHIVE" | awk '{print $1}')
  [ "$ACTUAL" = "$SHA256" ] || { echo "FAIL checksum: got $ACTUAL want $SHA256" >&2; exit 1; }
  echo "checksum OK $SHA256"
elif [ "$DRY_RUN" != 1 ]; then echo "--archive required" >&2; exit 2; fi
[ "$DRY_RUN" = 1 ] || [ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
# Provisioning/user/unit/nftables via u10 (idempotent, dry-run aware)
if [ "$DRY_RUN" = 1 ]; then "$HERE/u10-pi-deskgw.sh" --dry-run --version "$VERSION";
else "$HERE/u10-pi-deskgw.sh" --version "$VERSION"; fi
run install -d -o root -g root -m 0755 "/opt/deskgw/$VERSION"
run tar -xzf "$ARCHIVE" -C "/opt/deskgw/$VERSION"
# Archive layout: deskgw/ package at root. Wrapper matches unit ExecStart.
if [ "$DRY_RUN" = 1 ]; then echo "DRY: write deskgw + deskgwctl wrappers in /opt/deskgw/$VERSION";
else printf '#!/bin/sh\nexec env PYTHONPATH=/opt/deskgw/current python3 -m deskgw --config /var/lib/deskgw/config.json\n' > "/opt/deskgw/$VERSION/deskgw"
printf '#!/bin/sh\nexec env PYTHONPATH=/opt/deskgw/current python3 -m deskgw.ctl "$@"\n' > "/opt/deskgw/$VERSION/deskgwctl"
chmod 0755 "/opt/deskgw/$VERSION/deskgw" "/opt/deskgw/$VERSION/deskgwctl"; fi
run chown -R root:root "/opt/deskgw/$VERSION"
run ln -sfn "/opt/deskgw/$VERSION" /opt/deskgw/current
# Provision keys/config as deskgw; prints client bearer once + pairing code.
# Refuses overwrite: re-running installer does not rotate secrets.
if [ "$DRY_RUN" = 1 ]; then
  echo "DRY: sudo -u deskgw python3 -m deskgw provision --state-dir /var/lib/deskgw --relay-url $RELAY_URL (if not provisioned)"
  echo "DRY: systemctl enable --now deskgw"
  echo "DRY: tailscale serve --bg http://127.0.0.1:58791  # https for client; verify hostname"
else
  if [ ! -f /var/lib/deskgw/config.json ]; then
    (cd /opt/deskgw/current && sudo -u deskgw env PYTHONPATH=/opt/deskgw/current python3 -m deskgw provision \
      --state-dir /var/lib/deskgw --relay-url "$RELAY_URL")
  else echo "already provisioned; secrets unchanged"; fi
  systemctl enable --now deskgw
  echo "Arm real-catalog writes: sudo -u deskgw /opt/deskgw/current/deskgwctl arm lr-write --minutes 480 --reason edits"
  echo "Next: tailscale serve https to 127.0.0.1:58791, client bearer to vault,"
  echo "pairing code to host installer, verify muse cannot read /var/lib/deskgw or reach relay 58790."
fi
