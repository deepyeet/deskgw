"""desklib: shared desktop ops. Client uses directly for muse-owned VM;
future deskgw host RDP imports same package (no duplication)."""
from .adapter import (ALLOWED_SUBCOMMANDS, CONNECT_PROPERTIES, AdapterError,
    PolicyError, REASON_CODES, RdpAdapter, TargetConfig,
    check_type_text, validate_chord)
from .batch import run_batch, validate_batch, wait_change, wait_stable
from .tunnel import SshTunnel, SshTunnelConfig
__all__=["ALLOWED_SUBCOMMANDS","CONNECT_PROPERTIES","AdapterError","PolicyError",
"RdpAdapter","REASON_CODES","TargetConfig","check_type_text","validate_chord","run_batch","validate_batch","wait_change","wait_stable","SshTunnel","SshTunnelConfig"]
