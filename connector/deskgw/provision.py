"""Pairing/provisioning (B3). Generates deskgw config + pairing code.

Secrets: client bearer plaintext returned once to owner (vault); relay bearer
plaintext stored only in deskgw config (0600); pairing code carries only
grant pubkey + relay bearer SHA256, safe to type on host. Grant seed file 0600.
"""
import base64
import hashlib
import json
import os
import secrets

from .core import PolicyError
from .ed25519 import Ed25519Signer
from .http_api import validate_relay_url


def pairing_encode(grant_pubkey_hex, relay_bearer_sha256):
    payload = {"v": 1, "grant_pubkey": grant_pubkey_hex,
               "relay_bearer_sha256": relay_bearer_sha256}
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def pairing_decode(code):
    try:
        raw = base64.urlsafe_b64decode(code + "=" * (-len(code) % 4))
        payload = json.loads(raw)
    except Exception:
        raise PolicyError("bad pairing code") from None
    if payload.get("v") != 1 \
            or not _hex(payload.get("grant_pubkey"), 64) \
            or not _hex(payload.get("relay_bearer_sha256"), 64):
        raise PolicyError("bad pairing code")
    return payload


def _hex(v, n):
    return isinstance(v, str) and len(v) == n and all(c in "0123456789abcdef" for c in v)


def _write_0600(path, data: bytes):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)


def provision(state_dir, relay_url=None, bind="127.0.0.1",
              port=58791, client_bearer=None):
    """Create config.json + grant-seed in state_dir (must exist, 0700).
    Refuses to overwrite. Returns dict with client_bearer (once) + pairing."""
    relay_url = validate_relay_url(relay_url)  # tailnet pin, required
    config_path = os.path.join(state_dir, "config.json")
    seed_path = os.path.join(state_dir, "grant-seed")
    if os.path.exists(config_path) or os.path.exists(seed_path):
        raise PolicyError("already provisioned; refusing to overwrite")
    client_bearer = client_bearer or secrets.token_urlsafe(32)
    if len(client_bearer) < 32:
        raise PolicyError("client bearer too short")
    relay_bearer = secrets.token_urlsafe(32)
    seed = secrets.token_bytes(32)
    signer = Ed25519Signer(seed)
    relay_hash = hashlib.sha256(relay_bearer.encode()).hexdigest()
    config = {
        "bind": bind, "port": port,
        "client_bearer_sha256": hashlib.sha256(client_bearer.encode()).hexdigest(),
        "relay_url": relay_url, "relay_bearer": relay_bearer,
        "grant_seed_file": seed_path,
        "audit_path": os.path.join(state_dir, "audit.jsonl"),
        "ctl_socket": "/run/deskgw/ctl.sock",
        "ctl_allowed_uids": [],
    }
    _write_0600(seed_path, seed)
    try:
        _write_0600(config_path, json.dumps(config, indent=2).encode() + b"\n")
    except Exception:
        os.unlink(seed_path)
        raise
    return {"client_bearer": client_bearer,
            "pairing_code": pairing_encode(signer.public_key.hex(), relay_hash),
            "grant_pubkey": signer.public_key.hex(),
            "config_path": config_path}
