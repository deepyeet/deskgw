# desklib (A1)
Shared desktop ops: adapter (U1, +no-NLA xrdp vm-only), batch/wait, imaging skeleton, SSH-tunnel VM target config.
Client desktop = direct desklib to muse-owned VM (env DESKLIB_SSH_HOST/BINARY/USERNAME/CERT_SHA256/PASSWORD_FILE), no deskgw/lease/human.
deskgw shrunk: vm scope deleted, host-view/host-control merged to disabled host, lr-read/lr-write remain.
rdp_adapter.py is compat shim. No deployment; ironrdp CLI spelling U0.
