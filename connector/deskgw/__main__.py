"""deskgw daemon entry: HTTP lr API + ctl socket. Config from provision.py.
Usage: python3 -m deskgw --config /var/lib/deskgw/config.json
       python3 -m deskgw selfcheck --config /var/lib/deskgw/config.json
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
from .host import HostConfig, HostService
from .http_api import LrApi, RelayClient, make_server
from .owner_http import OwnerApi, OwnerConfig, OwnerService
from .provision import merge_host_rdp, provision
from .selfcheck import run_selfcheck


def _load_config(path):
    # lstat regular/size first: a FIFO/dir at the config path must
    # refuse, not hang the selfcheck/daemon on open (review).
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) \
            or (st.st_mode & 0o077) or st.st_size > (1 << 20):
        raise PolicyError("config must be regular file mode 0600, no symlink")
    with open(path) as f:
        cfg = json.load(f)
    if not isinstance(cfg, dict):
        raise PolicyError("config must be a JSON object")
    return cfg


def _configured_owner(gw, cfg, host_enabled):
    """OwnerService for an explicitly enabled owner page, else
    None. Raises PolicyError when owner.enabled is set but the
    page cannot run (host RDP disabled, bad origin/RP, corrupt
    credential file, python3-cryptography missing): startup is
    fail-closed, the daemon refuses to run agent/lr surfaces
    while the configured owner STOP/arm page is silently dead."""
    owner_cfg = OwnerConfig.from_dict(cfg.get("owner"))
    if not owner_cfg.enabled:
        return None
    if not host_enabled:
        raise PolicyError(
            "owner.enabled requires host_rdp.enabled")
    return OwnerService(gw, owner_cfg)


def _bind_owner_server(gw, owner, agent_port):
    """Bind the owner listener or raise PolicyError. A port
    collision (including owner.port == agent port) is a startup
    refusal, never a crash after other surfaces started and
    never a squatter silently serving the owner page."""
    if isinstance(agent_port, int) \
            and owner.cfg.port == agent_port:
        raise PolicyError(
            "owner.port must differ from the agent port")
    try:
        return make_server(OwnerApi(gw, owner), "127.0.0.1",
                           owner.cfg.port)
    except OSError as e:
        raise PolicyError(
            f"owner port {owner.cfg.port} unavailable: "
            f"{e.strerror or e}") from None


def _owner_startup_refusal(gw, error):
    """Audit (best effort) + stderr for a fail-closed owner
    startup refusal; returns the process exit code."""
    try:
        gw.audit.append("host_config_refused",
                        {"reason": f"owner: {error}"[:200]})
    except Exception:
        pass
    print(f"deskgw: owner page configured but cannot start: "
          f"{error}; refusing to start", file=sys.stderr,
          flush=True)
    return 1


def main(argv=None):
    p = argparse.ArgumentParser(prog="deskgw")
    sub = p.add_subparsers(dest="cmd")
    pv = sub.add_parser("provision")
    pv.add_argument("--state-dir", default="/var/lib/deskgw")
    pv.add_argument("--client-bearer-stdin", action="store_true",
                    help="read client bearer from stdin (vault); never argv")
    pv.add_argument("--relay-url", required=True,
                    help="http://<host>.<tailnet>.ts.net:58790 or tailnet IP")
    sc = sub.add_parser("selfcheck",
                        help="host self-check: JSON list, exit 1 on failure")
    sc.add_argument("--config", default="/var/lib/deskgw/config.json")
    hc = sub.add_parser("host-config",
                        help="merge host_rdp block from stdin JSON into config")
    hc.add_argument("--config", default="/var/lib/deskgw/config.json")
    dk = sub.add_parser("desktop",
                        help="agent-owned desktop service on a unix socket")
    dk.add_argument("--socket", required=True)
    dk.add_argument("--display", default=":90")
    dk.add_argument("--width", type=int, default=1600)
    dk.add_argument("--height", type=int, default=1000)
    dk.add_argument("--state-dir", required=True)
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
    if args.cmd == "selfcheck":
        # Always one JSON list on stdout, exit 1 on any failure
        # (review): a missing/unreadable/malformed config is a failed
        # check, not a traceback. Detail goes to stderr only.
        try:
            cfg = _load_config(args.config)
        except Exception as e:
            print(f"deskgw selfcheck: config unreadable: "
                  f"{type(e).__name__}: {e}", file=sys.stderr)
            print(json.dumps([{"name": "config", "ok": False,
                               "reason": "UNKNOWN"}]))
            return 1
        try:
            host_cfg = HostConfig.from_dict(cfg.get("host_rdp"))
        except PolicyError as e:
            print(f"deskgw selfcheck: host config refused: {e}",
                  file=sys.stderr)
            print(json.dumps([{"name": "host_config", "ok": False,
                               "reason": "UNKNOWN"}]))
            return 1
        try:
            checks = run_selfcheck(host_cfg)
        except Exception as e:
            print(f"deskgw selfcheck: check failed to run: "
                  f"{type(e).__name__}: {e}", file=sys.stderr)
            print(json.dumps([{"name": "selfcheck", "ok": False,
                               "reason": "UNKNOWN"}]))
            return 1
        print(json.dumps(checks))
        return 0 if all(c["ok"] for c in checks) else 1
    if args.cmd == "host-config":
        doc = json.load(sys.stdin)
        if not isinstance(doc, dict) or set(doc) - {"host_rdp", "owner"}:
            raise PolicyError("stdin must be {host_rdp, owner}")
        changed = merge_host_rdp(args.config, doc.get("host_rdp"),
                                 doc.get("owner"))
        print(json.dumps({"changed": changed}))
        return 0
    if args.cmd == "desktop":
        from .desktop import run_desktop
        return run_desktop(args)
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
        # Startup self-check (U2): failures go to stderr and health in
        # host-status; the gateway still starts so Lightroom stays up.
        # Arming host is what refuses.
        for check in host_svc.run_selfcheck():
            if not check["ok"]:
                print(f"deskgw selfcheck failed: {check['name']} "
                      f"({check['reason']})", file=sys.stderr, flush=True)
        # Restart never resurrects a lease (in-memory); disconnect any
        # orphaned daemon before accepting requests (best effort).
        try:
            host_cfg.adapter_factory()("view").disconnect()
        except Exception as e:
            print(f"deskgw orphan daemon disconnect failed: {e}",
                  file=sys.stderr, flush=True)
    # Owner passkey page (U11): separate listener, disabled
    # unless owner.enabled with exact origin/RP. If it is
    # enabled but cannot run (host disabled, invalid config,
    # corrupt credential, cryptography missing) startup fails
    # closed: refuse to start, refusal audited. Silently running
    # without the configured STOP/arm page is the unsafe mode.
    try:
        owner = _configured_owner(gw, cfg, host_cfg.enabled)
    except PolicyError as e:
        gw.owner = None
        return _owner_startup_refusal(gw, e)
    import hashlib
    from .provision import pairing_encode
    gw.pairing_code = pairing_encode(
        gw.grants.public_key_hex,
        hashlib.sha256(cfg["relay_bearer"].encode()).hexdigest())
    api = LrApi(gw, cfg["client_bearer_sha256"],
                RelayClient(cfg["relay_url"], cfg["relay_bearer"]),
                host=host_svc)
    # Bind both listeners before starting ctl/timer/serving, so
    # an owner port collision refuses startup with nothing else
    # running (fail-closed, audited) instead of crashing after
    # the agent surface came up.
    agent_port = cfg.get("port", 58791)
    owner_srv = None
    if owner is not None:
        # Loopback only, fixed separate port (58792 default):
        # tailscale serve 8444 -> here, phone-only by policy.
        try:
            owner_srv = _bind_owner_server(gw, owner, agent_port)
        except PolicyError as e:
            gw.owner = None
            return _owner_startup_refusal(gw, e)
    try:
        srv = make_server(api, cfg.get("bind", "127.0.0.1"),
                          agent_port)
    except BaseException:
        if owner_srv is not None:
            owner_srv.server_close()
        raise
    gw.leases.start_timer(interval=5.0)  # proactive expiry/idle teardown
    allowed = cfg.get("ctl_allowed_uids") or [os.getuid()]
    ctl = CtlServer(gw, cfg.get("ctl_socket", "/run/deskgw/ctl.sock"), allowed).start()
    if owner_srv is not None:
        import threading
        threading.Thread(target=owner_srv.serve_forever,
                         daemon=True, name="deskgw-owner").start()
    try:
        srv.serve_forever()
    finally:
        gw.leases.stop_timer()
        ctl.stop()
        if owner_srv is not None:
            owner_srv.shutdown()
            owner_srv.server_close()
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
