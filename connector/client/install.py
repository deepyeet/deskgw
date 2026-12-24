#!/usr/bin/env python3
"""Install the deskgw helper into a custom-connector directory.

Usage: install.py --dest DIR [--commit SHA] [--dry-run]

DIR is the connector directory (e.g. ~/workspace/custom-connectors/
custom.deskgw). Copies, atomically (temp file in the same directory +
os.replace):
  client/deskgw.py    -> DIR/bin/deskgw.py   (0755)
  client/CONNECTOR.md -> DIR/CONNECTOR.md    (0644)
  source commit       -> DIR/VERSION         (0644)
A unified diff of each changed text file is shown before copying.
Symlinked destinations are refused. connector.yaml is left untouched.
"""
import argparse, difflib, os, stat, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
FILES = [("deskgw.py", Path("bin/deskgw.py"), 0o755),
         ("CONNECTOR.md", Path("CONNECTOR.md"), 0o644)]


def source_commit():
    repo = HERE.parents[1]  # connector/client -> repo root
    try:
        out = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"],
                             capture_output=True, text=True, timeout=10)
        sha = out.stdout.strip()
        if out.returncode == 0 and len(sha) == 40:
            return sha
    except Exception:
        pass
    return "unknown"


def _refuse_symlink(path):
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise SystemExit(f"refusing symlinked destination: {path}")


def _atomic_write(dest, data, mode):
    _refuse_symlink(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".install-", dir=str(dest.parent))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.chmod(tmp, mode)
        os.replace(tmp, dest)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def install(dest, commit=None, dry_run=False, out=sys.stdout):
    dest = Path(dest).expanduser()
    if not dest.is_absolute():
        dest = (Path.cwd() / dest)
    _refuse_symlink(dest)
    _refuse_symlink(dest / "bin")
    plan = []
    for src_name, rel, mode in FILES:
        data = (HERE / src_name).read_bytes()
        plan.append((dest / rel, data, mode))
    # bin/desktop: two-line wrapper for the vm target (D4).
    plan.append((dest / "bin" / "desktop",
                 b"#!/bin/sh\n"
                 b'exec python3 "$(dirname "$0")/deskgw.py" '
                 b'--target vm "$@"\n', 0o755))
    version = ((commit or source_commit()) + "\n").encode()
    plan.append((dest / "VERSION", version, 0o644))
    changed = []
    for path, data, _mode in plan:
        _refuse_symlink(path)
        old = path.read_bytes() if path.exists() else None
        if old == data:
            print(f"unchanged {path}", file=out)
            continue
        changed.append(path)
        print(f"{'would update' if dry_run else 'update'} {path}",
              file=out)
        diff = difflib.unified_diff(
            (old or b"").decode(errors="replace").splitlines(keepends=True),
            data.decode(errors="replace").splitlines(keepends=True),
            fromfile=str(path), tofile=f"{path} (new)")
        out.writelines(diff)
    if not dry_run:
        for path, data, mode in plan:
            if path in changed:
                _atomic_write(path, data, mode)
    return changed


def main(argv=None):
    ap = argparse.ArgumentParser(prog="install.py")
    ap.add_argument("--dest", required=True,
                    help="connector directory, e.g. "
                         "~/workspace/custom-connectors/custom.deskgw")
    ap.add_argument("--commit", help="source commit for VERSION "
                                     "(default: git HEAD of this repo)")
    ap.add_argument("--dry-run", action="store_true",
                    help="show the diff, copy nothing")
    a = ap.parse_args(argv)
    try:
        install(a.dest, commit=a.commit, dry_run=a.dry_run)
    except BrokenPipeError:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
