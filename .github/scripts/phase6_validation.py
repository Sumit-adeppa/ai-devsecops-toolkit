#!/usr/bin/env python3
"""Fail-closed validation for authorized Phase 6 DAST and API testing.

This module makes no network requests. Its checks are technical guardrails,
not proof that a permission statement is genuine. A human reviewer must verify
written authorization and approve the exact scope before dispatching a scan.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit


@dataclass(frozen=True)
class Scope:
    target: str
    environment: str


def normalize_origin(value: str) -> str:
    """Return a canonical HTTP(S) origin or raise ValueError."""
    if not value or value != value.strip() or any(ch.isspace() for ch in value):
        raise ValueError("Target origin must be non-empty and contain no whitespace.")
    if "\\" in value or any(ord(ch) < 32 for ch in value) or "?" in value or "#" in value:
        raise ValueError("Target origin contains an invalid character, query, or fragment.")

    parsed = urlsplit(value)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError("Target must use HTTP or HTTPS.")
    if not parsed.netloc or parsed.hostname is None or parsed.netloc.endswith(":"):
        raise ValueError("Target must include a hostname and a valid optional port.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Credentials are not allowed in target origins.")
    if parsed.path not in {"", "/"}:
        raise ValueError("Target must be an origin only, without a path.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Target port is invalid.") from exc

    hostname = parsed.hostname.rstrip(".").lower()
    if not hostname:
        raise ValueError("Target hostname is invalid.")
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        try:
            hostname.encode("ascii")
        except UnicodeEncodeError as exc:
            raise ValueError("Use an ASCII/IDNA hostname in the approved origin.") from exc
        label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
        if len(hostname) > 253 or not re.fullmatch(rf"{label}(?:\.{label})*", hostname):
            raise ValueError("Target hostname is malformed.")

    default_port = 80 if scheme == "http" else 443
    host_part = f"[{hostname}]" if ":" in hostname else hostname
    authority = host_part if port in (None, default_port) else f"{host_part}:{port}"
    return f"{scheme}://{authority}"


def load_allowed_origins(path: Path) -> set[str]:
    if not path.is_file():
        raise ValueError("Target allowlist file is missing.")
    allowed: set[str] = set()
    for line_number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        entry = raw.strip()
        if not entry or entry.startswith("#"):
            continue
        try:
            canonical = normalize_origin(entry)
        except ValueError as exc:
            raise ValueError(f"Invalid allowlist entry on line {line_number}: {exc}") from exc
        if canonical in allowed:
            raise ValueError(f"Duplicate allowlist origin on line {line_number}.")
        allowed.add(canonical)
    return allowed


def _parse_utc(value: str, field: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{field} must be an ISO-8601 timestamp with a timezone.") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"{field} must include a timezone.")
    return parsed.astimezone(timezone.utc)


def validate_scope(
    payload: dict[str, str],
    allowlist: Path,
    now: datetime | None = None,
) -> Scope:
    required = (
        "target", "approved_scope", "authorization_confirmed", "approval_record",
        "environment", "window_start", "window_end", "operational_controls",
    )
    missing = [
        key for key in required
        if not isinstance(payload.get(key), str) or not payload[key].strip()
    ]
    if missing:
        raise ValueError("Missing required authorization/scope fields: " + ", ".join(missing))
    if payload["authorization_confirmed"].strip().lower() != "true":
        raise ValueError("Explicit authorization confirmation is required.")

    try:
        approval = json.loads(payload["approval_record"])
        controls = json.loads(payload["operational_controls"])
    except json.JSONDecodeError as exc:
        raise ValueError("Approval record and operational controls must be valid JSON objects.") from exc
    if not isinstance(approval, dict) or not isinstance(controls, dict):
        raise ValueError("Approval record and operational controls must be JSON objects.")
    for key in ("reference", "approved_by"):
        if not isinstance(approval.get(key), str) or not approval[key].strip():
            raise ValueError(f"Approval record is missing '{key}'.")
    for key in ("owner_contact", "stop_conditions"):
        if not isinstance(controls.get(key), str) or not controls[key].strip():
            raise ValueError(f"Operational controls are missing '{key}'.")

    target = normalize_origin(payload["target"])
    if target not in load_allowed_origins(allowlist):
        raise ValueError("Target is not an exact match in .security/allowed-targets.txt.")

    environment = payload["environment"].strip().lower()
    if environment not in {"staging", "test", "development", "local"}:
        raise ValueError("Environment must be staging, test, development, or local.")

    limits = {
        "approved_scope": (payload["approved_scope"], 1000),
        "approval reference": (approval["reference"], 256),
        "approver": (approval["approved_by"], 256),
        "owner contact": (controls["owner_contact"], 256),
        "stop conditions": (controls["stop_conditions"], 1000),
    }
    for label, (value, maximum) in limits.items():
        if len(value.strip()) > maximum:
            raise ValueError(f"{label} exceeds its maximum length.")
    if len(payload["approved_scope"].strip()) < 10:
        raise ValueError("Approved scope must describe the permitted application/API surface.")
    if approval["reference"].strip().lower() in {"none", "n/a", "na", "tbd", "unknown"}:
        raise ValueError("Authorization reference must identify written approval.")
    if len(controls["stop_conditions"].strip()) < 10:
        raise ValueError("Stop conditions must be specific, not a placeholder.")

    start = _parse_utc(payload["window_start"].strip(), "window_start")
    end = _parse_utc(payload["window_end"].strip(), "window_end")
    if start >= end:
        raise ValueError("The approved test window must end after it starts.")
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None or current.utcoffset() is None:
        raise ValueError("Validation clock must be timezone-aware.")
    current = current.astimezone(timezone.utc)
    if not start <= current <= end:
        raise ValueError("The current time is outside the approved test window.")

    return Scope(target=target, environment=environment)


def resolve_schema_path(repository_root: Path, raw: str) -> Path:
    if not raw or raw != raw.strip() or any(ord(ch) < 32 for ch in raw):
        raise ValueError("Schema path must be non-empty and contain no control characters.")
    if "\\" in raw:
        raise ValueError("Use repository-relative schema paths with forward slashes.")
    candidate = Path(raw)
    if candidate.is_absolute() or candidate.drive or candidate.anchor or ":" in raw:
        raise ValueError("Absolute schema paths are not allowed.")
    if any(part in {"", ".", ".."} for part in raw.split("/")):
        raise ValueError("Schema path must not contain traversal or empty path segments.")
    if candidate.suffix.lower() not in {".json", ".yaml", ".yml"}:
        raise ValueError("Schema must use .json, .yaml, or .yml extension.")

    root = repository_root.resolve(strict=True)
    try:
        schema = (root / candidate).resolve(strict=True)
    except FileNotFoundError as exc:
        raise ValueError("OpenAPI schema does not exist.") from exc
    try:
        schema.relative_to(root)
    except ValueError as exc:
        raise ValueError("OpenAPI schema resolves outside the repository checkout.") from exc
    if not schema.is_file():
        raise ValueError("OpenAPI schema must be a regular file.")
    if schema.stat().st_size > 5 * 1024 * 1024:
        raise ValueError("OpenAPI schema exceeds the 5 MiB safety limit.")
    return schema


def parse_approved_api_paths(raw: str) -> list[str]:
    try:
        values = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError("Approved API paths must be a JSON array of exact OpenAPI path strings.") from exc
    if not isinstance(values, list) or not values or len(values) > 10:
        raise ValueError("Provide between 1 and 10 approved API paths.")
    if any(not isinstance(value, str) for value in values):
        raise ValueError("Every approved API path must be a string.")
    if len(set(values)) != len(values):
        raise ValueError("Approved API paths must not contain duplicates.")
    for value in values:
        if (not value.startswith("/") or value.startswith("//") or "?" in value
            or "#" in value or "\\\\" in value or any(ord(ch) < 32 for ch in value)
            or len(value) > 200 or any(part in {".", ".."} for part in value.split("/"))):
            raise ValueError(f"Invalid approved API path: {value!r}")
    return values


def validate_schema_document(path: Path, approved_paths: list[str]) -> str:
    content = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".json":
        data = json.loads(content)
    else:
        try:
            import yaml
        except ImportError as exc:
            raise ValueError("PyYAML is required to validate YAML OpenAPI schemas.") from exc
        data = yaml.safe_load(content)
    if not isinstance(data, dict):
        raise ValueError("OpenAPI schema root must be an object.")
    if not isinstance(data.get("openapi", data.get("swagger")), str):
        raise ValueError("Schema must declare an OpenAPI or Swagger version.")
    paths = data.get("paths")
    if not isinstance(paths, dict):
        raise ValueError("OpenAPI schema must contain a paths object.")
    if len(paths) > 50:
        raise ValueError("OpenAPI schema exceeds the 50-path limit.")
    get_operations = 0
    for path_item in paths.values():
        if not isinstance(path_item, dict):
            raise ValueError("Every OpenAPI path item must be an object.")
        if isinstance(path_item.get("get"), dict):
            get_operations += 1
    if get_operations > 20:
        raise ValueError("OpenAPI schema exceeds the 20-operation GET test limit.")
    missing_paths = [value for value in approved_paths if value not in paths]
    if missing_paths:
        raise ValueError("Approved API paths are not present in the schema: " + ", ".join(missing_paths))
    non_get = [value for value in approved_paths if not isinstance(paths[value].get("get"), dict)]
    if non_get:
        raise ValueError("Approved API paths must define GET operations: " + ", ".join(non_get))

    def reject_external_references(value: object) -> None:
        if isinstance(value, dict):
            for key, child in value.items():
                if key == "$ref" and isinstance(child, str):
                    # Keep the document self-contained. This prevents a schema
                    # from causing a tool to fetch remote references or read
                    # repository files outside the approved schema.
                    if not child.startswith("#/") or "\\\\" in child or ".." in child.split("/"):
                        raise ValueError("Only internal JSON Pointer $ref values are permitted.")
                reject_external_references(child)
        elif isinstance(value, list):
            for child in value:
                reject_external_references(child)

    reject_external_references(data)
    return "^(?:" + "|".join(re.escape(value) for value in approved_paths) + ")$"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--allowlist", type=Path, default=Path(".security/allowed-targets.txt"))
    parser.add_argument("--schema")
    parser.add_argument("--whole-origin", action="store_true")
    args = parser.parse_args()
    try:
        env_names = {
            "target": "TARGET",
            "approved_scope": "APPROVED_SCOPE",
            "approved_api_paths": "APPROVED_API_PATHS",
            "authorization_confirmed": "AUTHORIZATION_CONFIRMED",
            "approval_record": "APPROVAL_RECORD",
            "environment": "TEST_ENVIRONMENT",
            "window_start": "TEST_WINDOW_START",
            "window_end": "TEST_WINDOW_END",
            "operational_controls": "OPERATIONAL_CONTROLS",
        }
        payload = {key: os.environ.get(env_name, "") for key, env_name in env_names.items()}
        scope = validate_scope(payload, args.allowlist)
        if args.whole_origin and os.environ.get("WHOLE_ORIGIN_CONFIRMED", "").lower() != "true":
            raise ValueError("Confirm that the entire origin is approved for passive crawling.")
        schema = None
        paths_regex = None
        if args.schema:
            schema = resolve_schema_path(Path.cwd(), args.schema)
            approved_paths = parse_approved_api_paths(payload["approved_api_paths"])
            paths_regex = validate_schema_document(schema, approved_paths)
        output_path = os.environ.get("GITHUB_OUTPUT")
        if output_path:
            with open(output_path, "a", encoding="utf-8") as output:
                output.write(f"target={scope.target}\n")
                if schema and paths_regex:
                    output.write(f"schema={schema.relative_to(Path.cwd().resolve()).as_posix()}\n")
                    output.write(f"paths_regex={paths_regex}\n")
                    output.write(f"paths_regex={paths_regex}\n")
        print(f"Phase 6 scope validation passed for approved {scope.environment} origin.")
        if schema:
            print("OpenAPI schema validation passed.")
        return 0
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
        print(f"Phase 6 validation failed: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
