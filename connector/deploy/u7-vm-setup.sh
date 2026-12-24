#!/usr/bin/env bash
# HISTORICAL ONLY (U13 deleted the VM-direct client; tag
# vm-direct-last; legacy Pi installers superseded by the Ansible
# role): retained for reference, do not run.
# U7: Ubuntu dev VM setup — xrdp + XFCE + firewall. Run INSIDE the VM as root (Yiyang/agent with sudo in VM only).
# Dev VM default spec (create VM first, Hyper-V): 8 vCPU, dynamic RAM 8-20GB, 200GB VHDX, nested virt ON, no shared folders/clipboard.
set -euo pipefail
DRY_RUN=0; PI_TAILNET_IP=""; VM_USER="${SUDO_USER:-muse}"
while [ $# -gt 0 ]; do case "$1" in
  --dry-run) DRY_RUN=1; shift;;
  --pi-ip) PI_TAILNET_IP="$2"; shift 2;;
  --user) VM_USER="$2"; shift 2;;
  *) echo "unknown arg: $1" >&2; exit 2;; esac; done
run(){ if [ "$DRY_RUN" = 1 ]; then printf 'DRY: %s\n' "$*"; else "$@"; fi; }
[ -z "$PI_TAILNET_IP" ] || echo "note: --pi-ip ignored in v3 (xrdp localhost via SSH tunnel, no deskgw)" >&2
echo "VM spec reminder: 8 vCPU / 8-20GB dynamic / 200GB / nested virt / no shares"
run apt-get update
run apt-get install -y xrdp xfce4 xfce4-terminal dbus-x11 ufw openssl
# xrdp: TLS, no NLA/CredSSP (U0 assumption), XFCE session
run sed -i 's|^port=.*|port=tcp://127.0.0.1:3389|' /etc/xrdp/xrdp.ini
run sed -i 's/^security_layer=.*/security_layer=tls/' /etc/xrdp/xrdp.ini
run sed -i 's/^crypt_level=.*/crypt_level=high/' /etc/xrdp/xrdp.ini
if [ "$DRY_RUN" = 0 ]; then echo "xfce4-session" > "/home/$VM_USER/.xsession"; chown "$VM_USER:$VM_USER" "/home/$VM_USER/.xsession"; else echo "DRY: write ~/.xsession xfce4-session"; fi
run adduser xrdp ssl-cert
# Verify xrdp.ini edits actually landed (sed no-op guard)
if [ "$DRY_RUN" = 0 ]; then
  grep -qx 'port=tcp://127.0.0.1:3389' /etc/xrdp/xrdp.ini || { echo "xrdp port not localhost" >&2; exit 1; }
  grep -qx 'security_layer=tls' /etc/xrdp/xrdp.ini || { echo "xrdp security_layer not tls" >&2; exit 1; }
else echo "DRY: grep-verify xrdp.ini port/security_layer"; fi
# Random VM-only RDP password (xrdp auth; ssh password auth stays off)
if [ "$DRY_RUN" = 1 ]; then echo "DRY: provision ~/.config/desklib/rdp-password 0600 + chpasswd if absent";
else
  install -d -o "$VM_USER" -g "$VM_USER" -m 0700 "/home/$VM_USER/.config/desklib"
  if [ ! -s "/home/$VM_USER/.config/desklib/rdp-password" ]; then
    pw="$(openssl rand -base64 24)"; printf '%s:%s\n' "$VM_USER" "$pw" | chpasswd
    (umask 077; printf '%s' "$pw" > "/home/$VM_USER/.config/desklib/rdp-password")
    chown "$VM_USER:$VM_USER" "/home/$VM_USER/.config/desklib/rdp-password"
    chmod 0600 "/home/$VM_USER/.config/desklib/rdp-password"; unset pw
  fi
fi
run systemctl enable --now xrdp
# Firewall: default deny in, no 3389 allow (localhost only), ssh only tailnet CGNAT
run ufw default deny incoming
run ufw default allow outgoing
run ufw allow from 100.64.0.0/10 to any port 22 proto tcp
run ufw --force enable
echo "Next: retrieve RDP password via ssh cat ~/.config/desklib/rdp-password into client DESKLIB_PASSWORD_FILE (0600); cert fingerprint: openssl x509 -in /etc/xrdp/cert.pem -noout -fingerprint -sha256"
