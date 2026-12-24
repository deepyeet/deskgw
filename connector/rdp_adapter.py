"""Compat shim: adapter moved to desklib.adapter (A1)."""
from desklib.adapter import *  # noqa: F401,F403
from desklib import adapter as _a
import sys as _sys
_sys.modules[__name__]=_a
