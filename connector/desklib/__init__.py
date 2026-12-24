"""desklib: shared desktop ops for the deskgw host RDP service.
The VM-direct client path was deleted in U13 (tag vm-direct-last)."""
from .adapter import (ALLOWED_SUBCOMMANDS, CONNECT_PROPERTIES, AdapterError,
    InputNotSent, PolicyError, REASON_CODES, RdpAdapter, TargetConfig,
    TypePartial, check_type_text, validate_chord, validate_mods)
from .agent_rpc import AgentRpc, RpcError, RpcTimeout, RpcTransportError
from .batch import redacted_batch_summary, validate_host_batch
__all__=["ALLOWED_SUBCOMMANDS","CONNECT_PROPERTIES","AdapterError","PolicyError",
"InputNotSent","TypePartial","AgentRpc","RpcError","RpcTimeout","RpcTransportError",
"RdpAdapter","REASON_CODES","TargetConfig","check_type_text","validate_chord",
"validate_mods","redacted_batch_summary","validate_host_batch"]
