#!/usr/bin/env bash
# HISTORICAL ONLY (U13 deleted the VM-direct client; tag
# vm-direct-last; legacy Pi installers superseded by the Ansible
# role): retained for reference, do not run.
# U10 v3: Pi deskgw provisioning (Lightroom gateway only; host RDP deferred, VM direct). YIYANG runs as root on Pi after review. Agent must NOT run this.
set -euo pipefail
DRY_RUN=0; VERSION=""; MIN_FREE_GB=2
while [ $# -gt 0 ]; do case "$1" in
  --dry-run) DRY_RUN=1; shift;;
  --version) VERSION="$2"; shift 2;;
  *) echo "unknown arg: $1" >&2; exit 2;; esac; done
run(){ if [ "$DRY_RUN" = 1 ]; then printf 'DRY: %s\n' "$*"; else "$@"; fi; }
# Disk free check (design: require >=1.5GB, use 2GB)
FREE_KB=$(df -Pk / | awk 'NR==2{print $4}')
if [ "$FREE_KB" -lt $((MIN_FREE_GB*1024*1024)) ]; then echo "FAIL: <${MIN_FREE_GB}GB free on / ($FREE_KB KB). Free space first." >&2; [ "$DRY_RUN" = 1 ] || exit 1; fi
# deskgw user: no shell, no sudo, no groups
if ! id deskgw >/dev/null 2>&1; then run useradd --system --home-dir /var/lib/deskgw --create-home --shell /usr/sbin/nologin deskgw; fi
run install -d -o deskgw -g deskgw -m 0700 /var/lib/deskgw /run/deskgw
run install -d -o root -g root -m 0755 /opt/deskgw
if [ -n "$VERSION" ]; then case "$VERSION" in *[!A-Za-z0-9._-]*|.*) echo "bad --version" >&2; exit 2;; esac; run ln -sfn "/opt/deskgw/$VERSION" /opt/deskgw/current; fi
# systemd unit with hardening
UNIT=/etc/systemd/system/deskgw.service
if [ "$DRY_RUN" = 1 ]; then echo "DRY: write $UNIT (hardened)"; else cat > "$UNIT" <<'EOF'
[Unit]
Description=deskgw Lightroom gateway
After=network-online.target tailscaled.service
[Service]
User=deskgw
Group=deskgw
ExecStart=/opt/deskgw/current/deskgw
RuntimeDirectory=deskgw
RuntimeDirectoryMode=0700
StateDirectory=deskgw
StateDirectoryMode=0700
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
CapabilityBoundingSet=
LimitCORE=0
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
Restart=on-failure
[Install]
WantedBy=multi-user.target
EOF
fi
run systemctl daemon-reload
# nftables: muse/muse2 egress to relay 58790 denied; deskgw/yiyang allowed (uid-based). No 3389 rule: host RDP deferred, VM xrdp via SSH tunnel.
# Persistence: /etc/nftables.conf must include the fragment exactly once and
# nftables.service must be enabled, else rules vanish on reboot. Reload is
# idempotent: create-if-absent + flush + redefine, never duplicate rules.
NFT=/etc/nftables.d/deskgw.nft
NFT_CONF=/etc/nftables.conf
NFT_INCLUDE='include "/etc/nftables.d/deskgw.nft"'
if [ "$DRY_RUN" = 1 ]; then
  echo "DRY: write $NFT (idempotent flush+redefine), nft -c -f, nft -f"
  echo "DRY: ensure $NFT_CONF contains exactly once: $NFT_INCLUDE"
  echo "DRY: systemctl enable nftables"
else
  mkdir -p /etc/nftables.d
  cat > "$NFT" <<'EOF'
table inet deskgw
flush table inet deskgw
table inet deskgw {
  chain output {
    type filter hook output priority 0; policy accept;
    meta skuid { "muse", "muse2" } tcp dport { 58790 } drop
  }
}
EOF
  nft -c -f "$NFT" && nft -f "$NFT"
  # Persist across reboot without clobbering an existing ruleset file.
  if [ ! -f "$NFT_CONF" ]; then
    printf '#!/usr/sbin/nft -f\nflush ruleset\n%s\n' "$NFT_INCLUDE" > "$NFT_CONF"
    chmod 0755 "$NFT_CONF"
  elif ! grep -qxF "$NFT_INCLUDE" "$NFT_CONF"; then
    printf '\n%s\n' "$NFT_INCLUDE" >> "$NFT_CONF"
  fi
  # Verify the persisted config parses as a whole (catches include errors).
  nft -c -f "$NFT_CONF"
  systemctl enable nftables
fi
echo "Done (dry=$DRY_RUN). Next Yiyang: install release archive to /opt/deskgw/<version> verify SHA256, systemctl enable --now deskgw, create bearer in vault, verify muse cannot read /var/lib/deskgw /run/deskgw or reach 58790, reboot test no lr-write lease."
