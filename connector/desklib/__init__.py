"""desklib: shared desktop ops. Client uses directly for muse-owned VM;
future deskgw host RDP imports same package (no duplication)."""
from .adapter import (ALLOWED_SUBCOMMANDS, CONNECT_PROPERTIES, AdapterError,
    InputNotSent, PolicyError, REASON_CODES, RdpAdapter, TargetConfig,
    TypePartial, check_type_text, validate_chord, validate_mods)
from .agent_rpc import AgentRpc, RpcError, RpcTimeout, RpcTransportError
from .batch import run_batch, validate_batch, wait_change, wait_stable
from .tunnel import SshTunnel, SshTunnelConfig
__all__=["ALLOWED_SUBCOMMANDS","CONNECT_PROPERTIES","AdapterError","PolicyError",
"InputNotSent","TypePartial","AgentRpc","RpcError","RpcTimeout","RpcTransportError",
"RdpAdapter","REASON_CODES","TargetConfig","check_type_text","validate_chord","validate_mods","run_batch","validate_batch","wait_change","wait_stable","SshTunnel","SshTunnelConfig"]
