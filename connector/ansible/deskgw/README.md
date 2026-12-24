# deskgw Ansible role (Pi, Lightroom gateway only)

Replaces `deploy/install-pi.sh` + `deploy/u10-pi-deskgw.sh` root scripts.
Owner applies via deepyeet/ansible PR; agent does not push or run against Pi.

## Use (in ansible repo)
No prebuilt artifact: the role clones the deskgw source repo on the Pi
at a pinned commit and builds the release archive there during the run,
so an empty Pi + this repo + vault recreates the service. Owner sets in
group_vars/monolith/vars.yml: `deskgw_enabled: true`,
`deskgw_repo_url`, `deskgw_repo_commit` (full 40-char SHA; upgrade =
bump it), optionally `deskgw_repo_subdir` (default `connector/deskgw`)
and `deskgw_repo_key_file` for a private repo. Run
`deploy/make-vault-bearer.sh` once (vault password prompt only).

```yaml
- hosts: monolith
  become: true
  roles:
    - role: deskgw
      tags: [deskgw]
```

Check first: `ansible-playbook playbooks/deskgw.yml --check --diff --tags deskgw`
Apply: `ansible-playbook playbooks/deskgw.yml --tags deskgw`
Note: check mode skips clone/build/extraction/provision/start, so clean check does not prove those.

## Relay (lrcrelay, Windows host)
Same source repo, same pinned commit, subdir `connector/lrcrelay`.
Not built by this Pi role. Build from source on any Go machine:
`git clone <repo> && git checkout <commit> && cd connector/lrcrelay &&
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o lrcrelay.exe .`
then install on juju-pc with `deploy/install-host.ps1` (hash the exe you
just built; pairing code from `deskgwctl pair`). `deploy/build-artifacts.sh`
remains as a convenience builder, not a deployment dependency.

## Secrets
None in repo. `deploy/make-vault-bearer.sh` generates the bearer and
encrypts it into group_vars/monolith/vault.yml via ansible-vault
encrypt_string (owner types vault password once, value never shown);
role passes it via stdin with
no_log, never prints it. Without it provisioning is manual (role prints the
command, service not started). Pairing code is not printed by the role;
retrieve after start: `sudo -u deskgw /opt/deskgw/current/bin/deskgwctl pair`.
Keys/config generated on target under `/var/lib/deskgw` (0700). Re-runs never
rotate secrets.

## What it does
deskgw system user nologin, state/run 0700, git+python3 ensured, source
cloned root-only to /opt/deskgw/src/<commit>, HEAD==pin and clean tree
asserted, archive built on target in root-only /opt/deskgw/archives,
extracted to root-owned /opt/deskgw/<commit12> + current symlink + bin/
wrappers, hardened systemd unit, disk gate. Idempotent, check-mode safe
(clone/build/provision skipped in check).

Arm: `sudo -u deskgw /opt/deskgw/current/bin/deskgwctl arm lr-write --minutes 480 --reason edits`
Then: tailscale serve https to 127.0.0.1:58791, verify muse cannot read
/var/lib/deskgw, reboot no-lease test. Disabled by default:
deskgw_enabled in group_vars/monolith/vars.yml.

## Upgrade / rollback
Upgrade: bump deskgw_repo_commit, re-run; new commit release dir, current
symlink flips, handler restarts, health check (401 unauth) verifies.
Rollback: set deskgw_repo_commit back to the previous SHA and re-run
(source/archive/release for it are retained); config/secrets unchanged. Removal: disable service, remove unit,
/opt/deskgw, /var/lib/deskgw, deskgw user.
