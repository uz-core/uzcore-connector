"""Adapters supplied as Python, for the sources a spec cannot express.

WHY THIS IS A DIRECTORY AND NOT A TEXTAREA
A plugin is ordinary Python running in the connector process -- the process
holding the national platform's HMAC key, the source credentials and the outbox.
Loading one is equivalent to granting shell access as the connector user. So a
plugin is a FILE a sysadmin puts on the host, subject to whatever review, file
permissions and change control that host already has. It is never pasted through
the browser, and the admin UI deliberately offers no way to create one. Anything
that can be pasted must be a declarative spec (`connector/declarative.py`),
which never becomes code.

The loader below therefore does no sandboxing and claims none. Its checks catch
MISTAKES -- a stale file, an adapter that forgot a required method, a plugin
whose key collides with a built-in -- and they would not stop an author who
meant harm. That is the correct threat model for something a sysadmin installed
on purpose; pretending otherwise would invite pasting.

WHAT A PLUGIN MUST PROVIDE
One module-level `TOOL`, a `catalog.Tool` whose telemetries name classes in the
same module:

    from connector import catalog
    from connector.adapters.plugins import plugin_adapter

    class AcmeAlertAdapter:
        name = "acme-alerts"
        finding_type = FindingType.ALERT
        @classmethod
        def from_config(cls, cfg): ...
        def collect(self, since): ...
        def to_finding(self, raw): ...
        def probe(self): ...

    TOOL = catalog.Tool(
        key="acme", label="ACME SIEM", description="...",
        provenance=catalog.PLUGIN,
        fields=[...],
        telemetries={"alerts": catalog.Telemetry(
            "alerts", "Detections", plugin_adapter(AcmeAlertAdapter), "alert",
            "poll_interval_seconds")},
    )

Before enabling one, run the conformance harness in `conformance.py` against a
sample record. It asserts the same properties we hold the built-in adapters to,
and the built-ins are tested against it so the bar is demonstrably the same one.
"""
from __future__ import annotations

import importlib.util
import logging
import sys
from pathlib import Path
from typing import Any, Dict, List

from ..core import catalog

log = logging.getLogger(__name__)

# Loaded plugin modules live under this synthetic package so `Telemetry.load()`
# -- which resolves "module:Class" through importlib -- can find them by name
# without the plugins directory being on sys.path.
PACKAGE = "connector_plugins"

_LOADED: Dict[str, Path] = {}


def plugin_adapter(cls: type) -> str:
    """The dotted string a `Telemetry` needs for a class defined in a plugin."""
    return f"{cls.__module__}:{cls.__qualname__}"


def _module_name(path: Path) -> str:
    return f"{PACKAGE}.{path.stem.replace('-', '_')}"


def load_file(path: Path) -> catalog.Tool:
    """Import one plugin file and register the tool it declares."""
    path = Path(path).resolve()
    if not path.is_file():
        raise FileNotFoundError(path)

    name = _module_name(path)
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    # Registered BEFORE execution so a plugin that imports itself, or defines
    # classes referenced by dotted name, resolves to this module and not a
    # second copy with its own separate classes.
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    except Exception:
        sys.modules.pop(name, None)
        raise

    tool = getattr(module, "TOOL", None)
    if not isinstance(tool, catalog.Tool):
        sys.modules.pop(name, None)
        raise ValueError(
            f"{path.name} defines no module-level TOOL (a catalog.Tool). A plugin "
            f"declares what it provides; the loader does not guess.")
    if tool.provenance != catalog.PLUGIN:
        tool.provenance = catalog.PLUGIN     # the loader is the authority on this

    for tel in tool.telemetries.values():
        try:
            cls = tel.load()
        except Exception as exc:
            sys.modules.pop(name, None)
            raise ValueError(
                f"{path.name}: telemetry {tel.key!r} names adapter {tel.adapter!r}, "
                f"which does not resolve ({exc}). Use plugin_adapter(YourClass) "
                f"rather than writing the string by hand.") from None
        for required in ("from_config", "collect", "to_finding"):
            if not hasattr(cls, required):
                sys.modules.pop(name, None)
                raise ValueError(
                    f"{path.name}: {cls.__name__} has no {required}(). See the "
                    f"SourceAdapter protocol in connector/adapters.py.")

    try:
        catalog.register(tool)
    except ValueError:
        sys.modules.pop(name, None)
        raise
    _LOADED[tool.key] = path
    log.info("loaded plugin %s from %s", tool.key, path)
    return tool


def load_dir(directory: Any) -> List[catalog.Tool]:
    """Load every `*.py` in a directory. One bad plugin does not stop the rest.

    Isolation matters more here than anywhere else in the loader: these files
    are third-party by definition, and a single syntax error taking out every
    other source -- including the built-in ones -- would be a self-inflicted
    outage on a connector that is otherwise fine.
    """
    d = Path(directory)
    if not d.is_dir():
        return []
    tools: List[catalog.Tool] = []
    for path in sorted(d.glob("*.py")):
        if path.name.startswith("_"):
            continue
        try:
            tools.append(load_file(path))
        except Exception as exc:
            log.error("plugin %s not loaded: %s", path.name, exc)
    return tools


def loaded() -> Dict[str, str]:
    """Which plugin tool came from which file. Shown in the UI."""
    return {k: str(v) for k, v in _LOADED.items()}


def unload(tool_key: str) -> None:
    path = _LOADED.pop(tool_key, None)
    catalog.unregister(tool_key)
    if path is not None:
        sys.modules.pop(_module_name(path), None)


# What is already loaded, so repeated calls are cheap. `load_all` runs on the
# config-overlay path, which the service executes EVERY cycle -- re-importing
# plugin modules and re-registering specs on every tick would be pure waste, and
# at a 10-second interval it is thousands of module imports a day.
_SPEC_STATE: Dict[str, str] = {}     # tool key -> serialised spec last loaded
_FILE_STATE: Dict[str, float] = {}   # plugin path -> mtime last loaded


def load_all(cfg: Any, store: Any = None) -> Dict[str, List[str]]:
    """Load every operator-supplied adapter: stored specs, then plugin files.

    Called before the config store is overlaid -- a supplied tool has to be in
    the catalog before `overlay_store` can map its saved connection settings
    onto Config.

    Idempotent, and re-loads on change: an edited spec is picked up on the next
    cycle without a restart, which is what makes the UI's save button mean
    something. A plugin file is re-imported when its mtime moves.

    Neither tier can stop the connector starting. A broken spec or a plugin that
    raises on import is logged and skipped, because the built-in sources are
    almost certainly fine and taking them down over someone else's file would be
    a self-inflicted outage.
    """
    import json

    from ..adapters import declarative

    result: Dict[str, List[str]] = {"specs": [], "plugins": []}

    if store is not None:
        wanted = {r["tool_key"]: r["spec"] for r in store.list_specs(enabled_only=True)}
        for key in list(_SPEC_STATE):
            if key not in wanted:               # disabled or deleted in the UI
                try:
                    declarative.unregister_spec(key)
                except Exception:               # noqa: BLE001 - already gone
                    pass
                _SPEC_STATE.pop(key, None)
        for key, spec in wanted.items():
            blob = json.dumps(spec, sort_keys=True)
            if _SPEC_STATE.get(key) == blob:
                result["specs"].append(key)
                continue
            try:
                if key in _SPEC_STATE:
                    declarative.unregister_spec(key)
                declarative.register_spec(spec)
                _SPEC_STATE[key] = blob
                result["specs"].append(key)
            except Exception as exc:            # noqa: BLE001 - operator's document
                _SPEC_STATE.pop(key, None)
                log.error("declarative adapter %s not loaded: %s", key, exc)

    directory = getattr(cfg, "plugins_dir", "")
    if directory:
        d = Path(directory)
        if d.is_dir():
            for path in sorted(d.glob("*.py")):
                if path.name.startswith("_"):
                    continue
                key = str(path.resolve())
                try:
                    mtime = path.stat().st_mtime
                except OSError:
                    continue
                if _FILE_STATE.get(key) == mtime:
                    result["plugins"].append(path.stem)
                    continue
                try:
                    tool = load_file(path)
                    _FILE_STATE[key] = mtime
                    result["plugins"].append(tool.key)
                except Exception as exc:        # noqa: BLE001 - third-party file
                    _FILE_STATE.pop(key, None)
                    log.error("plugin %s not loaded: %s", path.name, exc)
    return result
