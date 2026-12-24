#!/usr/bin/env bash
# Owner runs ONCE in the ansible repo checkout; only interaction is the
# vault password prompt. Generates a random client bearer, encrypts it as
# vault_deskgw_client_bearer, appends to group_vars/monolith/vault.yml.
# The plaintext bearer is never printed or written to disk.
# Usage: make-vault-bearer.sh [vault.yml path]
set -euo pipefail
vault="${1:-group_vars/monolith/vault.yml}"
command -v ansible-vault >/dev/null || { echo "ansible-vault not found" >&2; exit 2; }
if [ -f "$vault" ] && grep -q 'vault_deskgw_client_bearer' "$vault"; then
  echo "$vault already has vault_deskgw_client_bearer; refusing to rotate" >&2; exit 1
fi
bearer="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
mkdir -p "$(dirname "$vault")"
# encrypt_string prompts for the vault password; bearer passes via stdin only.
printf '%s' "$bearer" | ansible-vault encrypt_string --stdin-name vault_deskgw_client_bearer >> "$vault"
unset bearer
echo "Appended vault_deskgw_client_bearer to $vault (value not shown)."
echo "Next: ansible-playbook playbooks/deskgw.yml --tags deskgw"
