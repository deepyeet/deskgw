# desklib (A1)
Shared desktop ops: adapter (U1, +no-NLA xrdp vm-only, explicit input_level
none/limited/full, cancellable Popen process-group runner, runtime-dir env),
batch/wait (+ strict host batch schema), imaging (pixel diff/crop/JPEG via
Pillow, fail-closed without it), SSH-tunnel VM target config.
Client desktop = direct desklib to muse-owned VM (env DESKLIB_SSH_HOST/BINARY/USERNAME/CERT_SHA256/PASSWORD_FILE), no deskgw/lease/human.
deskgw: vm direct; host view/control lease via deskgw (disabled by default);
lr-read/lr-write remain.
rdp_adapter.py is compat shim. ironrdp-agent 0.2.0 real CLI (verified
2026-12-24 against pinned binary --help-agent + Pi probes): no --target;
connect() stops any prior daemon, `cert trust HOST:PORT SHA256` pins the
config fingerprint, `daemon start --overlay <generated 0600 .rdp>` with
ClearTextPassword read from the 0600 raw password file (overlay unlinked
after start, password never in argv/logs), then `connect --no-prompt
--no-auto-start --prop ...` fixed template, polling `status` report
(state/frame/credentials loaded) until Connected+frame. screenshot via
generated PNG path in runtime dir; input via mouse-move/mouse-button/
wheel/key-scancode/type-unicode (96-char chunks); disconnect also stops
the daemon.
