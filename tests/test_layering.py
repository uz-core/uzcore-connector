"""The package layout, enforced.

A directory called `core/` means nothing on its own -- it is a claim about what
depends on what, and a claim nobody checks is a claim that stops being true. So
this walks the imports and asserts the two rules the structure exists to hold.

Both are the SDK-core/adapter boundary from CLAUDE.md, expressed mechanically:
the core is built once and is identical in every organisation; adapters are the
only per-org part. The moment core imports an adapter, "identical everywhere"
is no longer something you can rely on by reading the directory name.
"""
from __future__ import annotations

import ast
import pathlib

import pytest

PKG = pathlib.Path(__file__).resolve().parent.parent / "connector"


def _toplevel_imports(path: pathlib.Path):
    """Module-scope imports only.

    Imports inside a function body are deliberately exempt: `scheduler` reaches
    the file adapter that way precisely because the dependency is real but must
    not be structural, and the same trick is what keeps `catalog` free of the
    adapters it resolves by dotted string.
    """
    tree = ast.parse(path.read_text())
    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield alias.name
        elif isinstance(node, ast.ImportFrom):
            if node.level:                       # relative: rebuild the dotted path
                here = path.relative_to(PKG).parts[:-1]
                up = node.level - 1
                base = list(here[:len(here) - up]) if up else list(here)
                mod = ".".join(base + ([node.module] if node.module else []))
                yield mod
            else:
                yield node.module or ""


def _modules(subdir):
    return sorted((PKG / subdir).rglob("*.py"))


@pytest.mark.parametrize("path", _modules("core"), ids=lambda p: p.name)
def test_core_does_not_import_an_adapter(path):
    """Core is built once and shipped identically everywhere. It must not name
    a source tool, or a per-org concern has leaked into the shared half."""
    offenders = [m for m in _toplevel_imports(path)
                 if m.startswith("adapters") or m.startswith("connector.adapters")]
    assert not offenders, (
        f"{path.name} imports {offenders} at module scope. If the dependency is "
        f"real, import it inside the function that needs it (see "
        f"scheduler._run_loop_cycle) so it stays out of the structure.")


def test_the_catalog_imports_nothing_from_the_package():
    """The catalog is what every layer reads: the UI renders from it, the runner
    iterates it, Config derives its fields from it. It resolves adapters by
    dotted string for exactly this reason -- an import here would make
    config -> catalog -> adapters -> config a cycle."""
    offenders = [m for m in _toplevel_imports(PKG / "core/catalog.py")
                 if m.startswith("connector") or not m.split(".")[0] in
                 {"importlib", "dataclasses", "typing", "urllib", "__future__"}]
    assert not offenders, f"catalog.py imports {offenders}"


@pytest.mark.parametrize("path", _modules("adapters"), ids=lambda p: str(p.name))
def test_no_adapter_imports_another_adapter(path):
    """Invariant #2. Two adapters may share a CLIENT module or a helper module
    -- that is what `client.py`, `lib.py` and `common.py` are for -- but an
    adapter importing an adapter couples two organisations' mappings together."""
    rel = path.relative_to(PKG / "adapters")
    if len(rel.parts) < 2:
        return                                   # shared support modules, not adapters
    tool = rel.parts[0]
    shared = {"client", "common", "lib", "ocsf"}
    for mod in _toplevel_imports(path):
        parts = mod.split(".")
        if "adapters" not in parts:
            continue
        i = parts.index("adapters")
        rest = parts[i + 1:]
        if len(rest) >= 2 and rest[0] != tool:
            pytest.fail(f"{rel} imports another tool's module: {mod}")
        if len(rest) == 2 and rest[1] not in shared:
            pytest.fail(f"{rel} imports {mod}; adapters may share only "
                        f"{sorted(shared)} modules")


def test_every_tool_directory_is_a_package():
    """A missing __init__.py makes the tool a namespace package that imports
    fine in the tree and vanishes from the wheel."""
    for d in (PKG / "adapters").iterdir():
        if d.is_dir() and d.name != "__pycache__":
            assert (d / "__init__.py").exists(), f"{d.name} has no __init__.py"


# --- the dotted strings ------------------------------------------------------

def test_every_declared_adapter_actually_resolves():
    """The catalog names adapters as text, so a rename cannot break loudly --
    no import error appears until the string is resolved, which happens during
    a collect cycle, where _source() catches it and the loop continues."""
    from connector.core import catalog

    assert catalog.check_adapters_resolve() == []


def test_the_resolution_check_reports_a_broken_string():
    """A check that cannot fail is not a check."""
    from connector.core import catalog

    tel = catalog.TOOLS["wazuh"].telemetries["alerts"]
    original = tel.adapter
    tel.adapter = "connector.nowhere:Missing"
    try:
        broken = catalog.check_adapters_resolve()
        assert len(broken) == 1 and "wazuh/alerts" in broken[0]
    finally:
        tel.adapter = original
    assert catalog.check_adapters_resolve() == []


def test_plugin_authors_only_need_the_top_level_package():
    """`connector/__init__.py` is the adapter API. The shipped template is what
    every third party copies, so if it reaches into an internal path, so will
    they -- and the next restructure breaks their file."""
    import re

    src = (PKG.parent / "examples/plugins/acme_siem.py").read_text()
    deep = sorted(set(re.findall(r"from (connector\.[a-z_.]+) import", src)))
    assert not deep, (
        f"the plugin template imports internal paths {deep}; import from "
        f"`connector` instead, which is the stable surface")


def test_the_documented_adapter_api_is_importable():
    import connector

    for name in ("Finding", "FindingType", "RawEvent", "stable_idempotency_key",
                 "catalog", "ocsf", "adapterlib", "plugin_adapter", "as_bool",
                 "Config"):
        assert hasattr(connector, name), f"connector.{name} is documented but missing"
        assert name in connector.__all__
