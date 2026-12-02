"""National cyber reporting connector — reference SDK.

THIS MODULE IS THE ADAPTER-AUTHOR API. Everything below is what a plugin in
`plugins_dir` may import, and it is the only part of the package with a
stability promise. Internals move -- this restructure moved most of them -- and
an adapter that imports `connector.<anything else>` is taking a dependency on
where a file happens to live today.

Writing a source adapter needs, in practice:

    from connector import (Finding, FindingType, RawEvent,   # the envelope
                           stable_idempotency_key,           # invariant #5
                           catalog, ocsf, adapterlib,        # declare + build
                           plugin_adapter, as_bool)

See `docs/adding-a-source.md`, and `examples/plugins/acme_siem.py` for a
working file. `connector.adapters.conformance.check_adapter` is the bar to
clear before enabling one; `connector check-adapter` runs it.
"""
from .models import (  # noqa: F401
    Finding, FindingType, RawEvent, Tier, SCHEMA_VERSION, stable_idempotency_key,
)
from .config import Config, as_bool  # noqa: F401
from .core.runtime import Runtime  # noqa: F401

# Submodules an adapter declares itself with and maps through. Imported here so
# `from connector import catalog, ocsf` keeps working wherever they live.
from .core import catalog  # noqa: F401
from .adapters import lib as adapterlib  # noqa: F401
from .adapters import ocsf  # noqa: F401
from .adapters.plugins import plugin_adapter  # noqa: F401

__version__ = "0.1.0"

__all__ = [
    "Finding", "FindingType", "RawEvent", "Tier", "SCHEMA_VERSION",
    "stable_idempotency_key", "Config", "Runtime", "as_bool",
    "catalog", "ocsf", "adapterlib", "plugin_adapter", "__version__",
]
