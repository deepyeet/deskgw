# desklib (A1)
Shared desktop ops: adapter (U1, +no-NLA xrdp vm-only, explicit input_level
none/limited/full, cancellable Popen process-group runner, runtime-dir env),
batch/wait (+ strict host batch schema), imaging (pixel diff/crop/JPEG via
Pillow, fail-closed without it), SSH-tunnel VM target config.
Client desktop = direct desklib to muse-owned VM (env DESKLIB_SSH_HOST/BINARY/USERNAME/CERT_SHA256/PASSWORD_FILE), no deskgw/lease/human.
deskgw: vm direct; host view/control lease via deskgw (disabled by default);
lr-read/lr-write remain.
rdp_adapter.py is compat shim. No deployment; ironrdp CLI spelling U0.
