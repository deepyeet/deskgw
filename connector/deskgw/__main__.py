"""deskgw daemon entry: HTTP lr API + ctl socket. Config from provision.py.
Usage: python3 -m deskgw --config /var/lib/deskgw/config.json
       python3 -m deskgw provision --state-dir /var/lib/deskgw
Bind default loopback; expose via tailscale serve (https) to client."""
import argparse
import json
import os
import stat
import sys

from .core import Gateway, PolicyError
from .ctl import CtlServer
from .ed25519 import Ed25519Signer
from .host import HostConfig, HostService, OwnerAuth
from .http_api import LrApi, RelayClient, make_server
from .provision import merge_host_rdp, provision


def _load_config(path):
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or (st.st_mode & 0o077):
        raise PolicyError("config must be regular file mode 0600, no symlink")
    with open(path) as f:
        return json.load(f)


def main(argv=None):
    p = argparse.ArgumentParser(prog="deskgw")
    sub = p.add_subparsers(dest="cmd")
    pv = sub.add_parser("provision")
    pv.add_argument("--state-dir", default="/var/lib/deskgw")
    pv.add_argument("--client-bearer-stdin", action="store_true",
                    help="read client bearer from stdin (vault); never argv")
    pv.add_argument("--relay-url", required=True,
                    help="http://<host>.<tailnet>.ts.net:58790 or tailnet IP")
    hc = sub.add_parser("host-config",
                        help="merge host_rdp block from stdin JSON into config")
    hc.add_argument("--config", default="/var/lib/deskgw/config.json")
    p.add_argument("--config", default="/var/lib/deskgw/config.json")
    args = p.parse_args(argv)
    if args.cmd == "provision":
        bearer = sys.stdin.read().strip() if args.client_bearer_stdin else None
        out = provision(args.state_dir, relay_url=args.relay_url, client_bearer=bearer)
        if not bearer:
            print("Put client bearer in vault now (shown once):")
            print(out["client_bearer"])
        print("Pairing code for host installer:")
        print(out["pairing_code"])
        return 0
    if args.cmd == "host-config":
        doc = json.load(sys.stdin)
        if not isinstance(doc, dict) or set(doc) - {"host_rdp", "owner_token_sha256"}:
            raise PolicyError("stdin must be {host_rdp, owner_token_sha256}")
        changed = merge_host_rdp(args.config, doc.get("host_rdp"),
                                 doc.get("owner_token_sha256"))
        print(json.dumps({"changed": changed}))
        return 0
    cfg = _load_config(args.config)
    with open(cfg["grant_seed_file"], "rb") as f:
        seed = f.read()
    # Host RDP: disabled unless host_rdp.enabled; invalid config fails
    # closed (host API refused, lr API stays up, refusal audited). Config
    # carries only the raw password file PATH, never a password value.
    host_cfg = HostConfig(enabled=False)
    host_refused = None
    try:
        host_cfg = HostConfig.from_dict(cfg.get("host_rdp"))
    except PolicyError as e:
        host_refused = str(e)[:200]
    gw = Gateway(audit_path=cfg.get("audit_path"), signer=Ed25519Signer(seed),
                 host_enabled=host_cfg.enabled,
                 host_max_minutes=host_cfg.lease_max_minutes)
    if host_refused:
        gw.audit.append("host_config_refused", {"reason": host_refused})
    host_svc = None
    owner = None
    if host_cfg.enabled:
        host_svc = HostService(gw, host_cfg)
        # Restart never resurrects a lease (in-memory); disconnect any
        # orphaned daemon before accepting requests (best effort).
        try:
            host_cfg.adapter_factory()("view").disconnect()
        except Exception:
            pass
        if cfg.get("owner_token_sha256"):
            try:
                owner = OwnerAuth(cfg["owner_token_sha256"])
            except PolicyError as e:
                # Malformed owner hash: owner page stays disabled, lr up.
                gw.audit.append("host_config_refused",
                                {"reason": str(e)[:200]})
                owner = None
    import hashlib
    from .provision import pairing_encode
    gw.pairing_code = pairing_encode(
        gw.grants.public_key_hex,
        hashlib.sha256(cfg["relay_bearer"].encode()).hexdigest())
    api = LrApi(gw, cfg["client_bearer_sha256"],
                RelayClient(cfg["relay_url"], cfg["relay_bearer"]),
                host=host_svc, owner=owner)
    gw.leases.start_timer(interval=5.0)  # proactive expiry/idle teardown
    allowed = cfg.get("ctl_allowed_uids") or [os.getuid()]
    ctl = CtlServer(gw, cfg.get("ctl_socket", "/run/deskgw/ctl.sock"), allowed).start()
    srv = make_server(api, cfg.get("bind", "127.0.0.1"), cfg.get("port", 58791))
    try:
        srv.serve_forever()
    finally:
        gw.leases.stop_timer()
        ctl.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
