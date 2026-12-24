# Deploy scripts

Live path: Track B (Pi deskgw via Ansible role) + B3 installers
below. Track A VM material is HISTORICAL ONLY: the VM-direct
client was deleted in U13 (last state tagged `vm-direct-last`);
do not run create-vm.ps1 / u7-vm-setup.sh / cloud-init to revive
it without a fresh owner decision.

## Track A VM (HISTORICAL, do not run)
Yiyang sitting 1, elevated PowerShell: `.\create-vm.ps1 -DryRun` review, then
`.\create-vm.ps1 -SshPubKey '<key>'`, paste one-time tailnet key. Prechecks
(qemu-img, Hyper-V, Default Switch, disk, VM absent) run before changes;
Ubuntu image SHA256-verified vs official SHA256SUMS (or -UbuntuSha256 pin);
failure cleanup removes created VM/files and zeroes key material.
VM: 8 vCPU, dynamic 8-20GB, 200GB, nested virt, auto-start, no shares/clipboard,
Production checkpoints with automatic checkpoints OFF (manual baseline after seed removal).
Cloud-init: SSH key only, tailscale, xrdp/XFCE on 127.0.0.1:3389 only, random
VM-only RDP password generated in-VM at ~/.config/desklib/rdp-password (0600;
ssh password auth remains off). Muse retrieves it via ssh into DESKLIB_PASSWORD_FILE.
After first boot: remove seed drive + delete seed.vhdx (tailnet key inside), baseline checkpoint.
`u7-vm-setup.sh [--dry-run]` is the in-VM equivalent/repair path (no --pi-ip in v3).

## Track B Pi deskgw (Lightroom; host RDP implemented, disabled by default)
Ansible role `../ansible/deskgw/` via deepyeet/ansible PR (owner applies;
no root installer script). Check: `ansible-playbook site.yml --check --diff --tags deskgw`.
deskgw user, hardened unit, nftables muse/muse2 egress drop to relay 58790 only,
disk gate, pinned release SHA256. Bearer to vault, verify isolation, reboot no-lease.

## Acceptance
VM (historical): (VM-direct client deleted in U13, tag
`vm-direct-last`) 3389 not tailnet-reachable, reboot recovers.
Pi: muse cannot read state/socket/creds or reach 58790; reboot restores no lr-write lease.

## B3 installers + pairing (script-only, dry-run first)
Pi: Ansible role `../ansible/deskgw/` (see its README). Checksum verified,
root-owned /opt/deskgw/<v> + current symlink + wrappers, provision as deskgw
(client bearer shown once -> vault; pairing code for host), enable service.
Legacy install-pi.sh/u10-pi-deskgw.sh retained for reference only, do not run.
Pairing code = grant pubkey + relay bearer SHA256 only, no secret.
Artifacts prebuilt by `build-artifacts.sh` into `../artifacts/`
(deskgw tgz + lrcrelay.exe + SHA256SUMS + deskgw-vars.yml, reproducible).
Host elevated: `.\install-host.ps1 -DryRun -Sha256 <lrcrelay.exe line of artifacts/SHA256SUMS> -PiIp <100.x> -PairingCode <code>`
then without. Verifies relay exe hash, firewall 58790 Pi-only, logon task,
config in C:\Program Files\lrcrelay\run.ps1.
Vault bearer: `make-vault-bearer.sh` once in ansible repo (vault password only).
Real catalog read/write choices: RealCatalog param empty = test only default.
