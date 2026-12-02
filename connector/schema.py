"""Local, edge validation against the published national schemas.

Validate before anything leaves the machine, so errors surface at the org
(with a clear message) instead of as a rejected blob they can't debug.
"""
from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Dict

from jsonschema import Draft202012Validator
from jsonschema import FormatChecker
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012


log = logging.getLogger(__name__)

# The schemas ship inside the package. `Config.schemas_dir` points here by
# default and exists so a deployment can validate against a pre-release copy.
# The directory holds ONLY the official UzCORE files -- nothing of ours.
PACKAGED_SCHEMAS = Path(__file__).resolve().parent / "schemas"


class ValidationError(Exception):
    def __init__(self, errors: list[str]):
        self.errors = errors
        super().__init__("; ".join(errors))


# The official UzCORE request schemas, vendored byte-identical from the
# published contract (https://rakhmatillo.github.io/uzcore-docs/, v1.2.0). An alert or incident row holds ONE item; these validate
# the request the transport assembles around a batch of them.
_REQUEST_SCHEMA_FILE = {
    "alert": "uzcore.alert.schema.json",
    "incident_report": "uzcore.incident-report.schema.json",
    "asset_inventory": "uzcore.asset-inventory.schema.json",
}


# Where a row's BODY sits inside the official request. An alert or incident
# row is one element of `alerts[]` / `incidents[]`, so it is checked against
# that very definition, by JSON pointer -- not against a copy that can drift.
# An asset row is one whole snapshot request, so the pointer is the root.
_BODY_POINTER = {
    "alert": "#/properties/alerts/items",
    "incident_report": "#/properties/incidents/items",
    "asset_inventory": "",
}


# The connector's INTERNAL outbox row. It never goes on the wire: the UzCORE
# request envelope (telemetry_type, org_id, collected_at, items[]) is built by
# the transport at send time. Kept in code, not in schemas/, because it is not
# part of the published contract. tenant_id is intentionally absent.
_ROW_SCHEMA: Dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "additionalProperties": False,
    "required": ["schema_version", "finding_type", "finding_id", "idempotency_key",
                 "tier", "observed_at", "reported_at", "connector", "body"],
    "properties": {
        "schema_version": {"type": "string", "const": "0.1.0"},
        "finding_type": {"type": "string", "enum": sorted(_BODY_POINTER)},
        "finding_id": {"type": "string", "format": "uuid"},
        "idempotency_key": {"type": "string", "minLength": 8, "maxLength": 200},
        "tier": {"type": "string", "enum": ["realtime", "batch"]},
        "observed_at": {"type": "string", "format": "date-time"},
        "reported_at": {"type": "string", "format": "date-time"},
        "connector": {
            "type": "object",
            "additionalProperties": False,
            "required": ["name", "version"],
            "properties": {"name": {"type": "string", "maxLength": 120},
                           "version": {"type": "string", "maxLength": 40}},
        },
        "body": {"type": "object"},
    },
}


# Fields the PLATFORM API already accepts but no published UzCORE release has
# yet. Added in memory only: the files stay byte-identical (the contract test
# pins their SHA-256). Source: the platform's connector API documentation
# (AlertFindingInfo.desc -- OCSF's name; the old `description` was renamed by
# nsoc-backend#36). Delete an entry once UzCORE publishes the field.
_PLATFORM_EXTENSIONS = {
    "uzcore.alert.schema.json": [
        (("properties", "alerts", "items", "properties", "finding_info", "properties"),
         "desc", {"type": "string", "minLength": 1, "maxLength": 8000}),
    ],
}


def read_schema(path: Path) -> Any:
    """One vendored schema file, plus the platform extensions for it."""
    with open(path, "r", encoding="utf-8") as fh:
        schema = json.load(fh)
    for parent, name, definition in _PLATFORM_EXTENSIONS.get(path.name, ()):
        node = schema
        for key in parent:
            node = node[key]
        node[name] = definition
    return schema


class SchemaValidator:
    def __init__(self, schemas_dir: str | Path | None = None):
        self.dir = self._resolve(schemas_dir)
        self._registry = self._build_registry()
        self._envelope = self._validator(_ROW_SCHEMA)
        self._requests = {ft: self._load(fn) for ft, fn in _REQUEST_SCHEMA_FILE.items()}
        self._bodies = {
            ft: self._validator({"$ref": self._requests[ft].schema["$id"] + pointer})
            for ft, pointer in _BODY_POINTER.items()}

    @staticmethod
    def _resolve(schemas_dir: str | Path | None) -> Path:
        """Fall back to the packaged schemas rather than failing to start.

        `schemas_dir` used to default to the directory ABOVE the package, so a
        config written under that layout can name a path that no longer holds
        the contract. Validation is not optional -- invariant #3 -- so a
        connector that cannot find its schemas would refuse to run and stop
        reporting entirely. Falling back keeps it reporting, and says so loudly.
        """
        if schemas_dir is None:
            return PACKAGED_SCHEMAS
        chosen = Path(schemas_dir)
        if all((chosen / fn).exists() for fn in _REQUEST_SCHEMA_FILE.values()):
            return chosen
        if all((PACKAGED_SCHEMAS / fn).exists() for fn in _REQUEST_SCHEMA_FILE.values()):
            log.warning("schemas_dir %s does not contain the UzCORE schemas; using "
                        "the ones packaged with this connector (%s). Update "
                        "schemas_dir or remove it to silence this.",
                        chosen, PACKAGED_SCHEMAS)
            return PACKAGED_SCHEMAS
        return chosen          # let the open() below raise a clear FileNotFoundError

    def _build_registry(self) -> Registry:
        """Every schema in the directory, addressable by its own `$id`.

        A row body is validated by a bare `$ref` into the official files' item
        definitions (`_BODY_POINTER`). Without a registry jsonschema
        would try to FETCH that URI -- a network call, per finding, inside the
        edge validator. So every `$id` in `schemas_dir` is pre-loaded here and
        the registry is left with no retrieve function: an unknown `$ref` raises
        `Unresolvable` locally instead of reaching for the network.
        """
        resources = []
        for path in sorted(self.dir.glob("*.json")):
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    # schema = json.load(fh)
                    schema = read_schema(path)
            except (OSError, ValueError) as exc:
                log.warning("skipping unreadable schema %s: %s", path.name, exc)
                continue
            uri = schema.get("$id") if isinstance(schema, dict) else None
            if uri:
                resources.append((uri, Resource(contents=schema, specification=DRAFT202012)))
        return Registry().with_resources(resources)

    def _load(self, filename: str) -> Draft202012Validator:
        # with open(self.dir / filename, "r", encoding="utf-8") as fh:
        #     return self._validator(json.load(fh))
        return self._validator(read_schema(self.dir / filename))

    def _validator(self, schema: Dict[str, Any]) -> Draft202012Validator:
        return Draft202012Validator(schema, format_checker=FormatChecker(),
                                    registry=self._registry)

    def validate_payload(self, payload: Dict[str, Any]) -> None:
        """Validate the full envelope, then the body against its type schema."""
        errors = [self._fmt(e) for e in self._envelope.iter_errors(payload)]
        if errors:
            raise ValidationError(errors)

        ft = payload.get("finding_type")
        body_validator = self._bodies.get(ft)
        if body_validator is None:
            raise ValidationError([f"unknown finding_type: {ft!r}"])
        body_errors = [self._fmt(e, prefix="body") for e in body_validator.iter_errors(payload.get("body", {}))]
        if body_errors:
            raise ValidationError(body_errors)

    def validate_body(self, finding_type: str, body: Dict[str, Any]) -> None:
        """Validate a bare body, with no envelope around it.

        The production HMAC path sends body-only (or an array of bodies) to the
        bulk endpoints, so this is what a receiver actually has to check.
        """
        body_validator = self._bodies.get(finding_type)
        if body_validator is None:
            raise ValidationError([f"unknown finding_type: {finding_type!r}"])
        errors = [self._fmt(e, prefix="body") for e in body_validator.iter_errors(body)]
        if errors:
            raise ValidationError(errors)

    def validate_request(self, finding_type: str, request: Dict[str, Any]) -> None:
        """Validate an assembled wire request -- envelope plus items -- against
        the official UzCORE schema. The items were each validated at enqueue;
        this is what covers the envelope the transport builds around them."""
        validator = self._requests.get(finding_type)
        if validator is None:
            raise ValidationError([f"no request schema for finding_type: {finding_type!r}"])
        errors = [self._fmt(e, prefix="request") for e in validator.iter_errors(request)]
        if errors:
            raise ValidationError(errors)

    @staticmethod
    def _fmt(err, prefix: str = "") -> str:
        loc = ".".join(str(p) for p in err.absolute_path)
        loc = f"{prefix}.{loc}" if prefix and loc else (prefix or loc or "<root>")
        return f"{loc}: {err.message}"
