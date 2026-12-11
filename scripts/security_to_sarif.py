#!/usr/bin/env python3
"""Convert the complete, sanitized consolidated security report to GitHub SARIF 2.1.0."""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import posixpath
import re
import sys
from collections import defaultdict
from pathlib import Path
from urllib.parse import quote, unquote
from typing import Any

SCANNERS = ("semgrep", "gitleaks", "osv", "trivy", "checkov", "zizmor")
TOOL_NAMES = {
    "semgrep": "Semgrep",
    "gitleaks": "Gitleaks",
    "osv": "OSV-Scanner",
    "trivy": "Trivy",
    "checkov": "Checkov",
    "zizmor": "zizmor",
}
SEVERITY_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
SARIF_LEVEL = {
    "INFO": "note",
    "LOW": "note",
    "MEDIUM": "warning",
    "HIGH": "error",
    "CRITICAL": "error",
}
MAX_RESULTS_PER_RUN = 5000
MAX_COMPRESSED_BYTES = 9_000_000
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
TOOL_URI = "https://github.com/Sumit-adeppa/ai-devsecops-toolkit"


def clean_text(value: Any, fallback: str, limit: int) -> str:
    """Return bounded printable text; never serialize arbitrary scanner fields."""
    if not isinstance(value, str) or not value.strip():
        value = fallback
    text = value[:limit]
    text = "".join(char for char in text if ord(char) in (9, 10) or ord(char) >= 32).strip() or fallback
    return text.encode("utf-8", "replace").decode("utf-8") or fallback


def repository_uri(value: Any) -> str | None:
    """Return a repository-relative SARIF artifact URI, rejecting unsafe paths."""
    if not isinstance(value, str) or not value.strip():
        return None
    raw = value.strip().replace(chr(92), "/")
    # Trivy's scanner container mounts the checked-out repository at /work.
    # Strip only this documented prefix; reject other absolute paths below.
    if raw.startswith("/work/"):
        raw = raw[len("/work/"):]
    decoded = unquote(raw)
    if (
        decoded.startswith("/")
        or re.match(r"^[A-Za-z]:", decoded)
        or re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", decoded)
        or any(ord(char) < 32 for char in decoded)
    ):
        return None
    if any(segment == ".." for segment in decoded.split("/")):
        return None
    normalized = posixpath.normpath(decoded)
    if normalized in ("", ".", "..") or normalized.startswith("../"):
        return None
    return quote(normalized, safe="/-._~")


def validate_report(report: Any) -> dict[str, Any]:
    """Require a complete valid report to avoid closing alerts from missing scans."""
    if not isinstance(report, dict) or report.get("schema_version") != 1:
        raise ValueError("Consolidated report must be a schema_version 1 JSON object.")
    errors = report.get("errors")
    if not isinstance(errors, list):
        raise ValueError("Consolidated report errors must be an array.")
    if errors:
        raise ValueError("SARIF upload blocked because the consolidated report contains errors.")
    scanners = report.get("scanners")
    if not isinstance(scanners, dict):
        raise ValueError("Consolidated report must include scanner status metadata.")
    incomplete = [
        scanner for scanner in SCANNERS
        if not isinstance(scanners.get(scanner), dict)
        or scanners[scanner].get("status") != "available"
    ]
    if incomplete:
        raise ValueError(
            "SARIF upload blocked because scanner reports are incomplete: "
            + ", ".join(incomplete)
        )
    findings = report.get("findings")
    if not isinstance(findings, list):
        raise ValueError("Consolidated report findings must be an array.")
    return report


def build_sarif(report: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build one SARIF run per scanner using only active normalized findings."""
    report = validate_report(report)
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for index, finding in enumerate(report["findings"]):
        if not isinstance(finding, dict):
            raise ValueError(f"Finding {index + 1} must be an object.")
        scanner = finding.get("scanner")
        if scanner not in SCANNERS:
            raise ValueError(f"Finding {index + 1} uses an unsupported scanner.")
        if finding.get("exception") is not None:
            continue

        level = finding.get("severity")
        if level not in SEVERITY_RANK:
            raise ValueError(f"Finding {index + 1} has an unsupported severity.")
        rule_id = clean_text(finding.get("rule_id"), "unspecified", 300)
        title = clean_text(finding.get("title"), "Security finding", 300)
        message = clean_text(finding.get("message"), title, 1000)
        uri = repository_uri(finding.get("path"))
        if uri is None:
            raise ValueError(
                f"Finding {index + 1} from {scanner} has no safe repository-relative file path; "
                "the JSON/Markdown report remains the complete record."
            )
        line = finding.get("line")
        if isinstance(line, bool) or not isinstance(line, int) or line <= 0:
            line = None

        grouped[scanner].append({
            "rule_id": rule_id,
            "severity": level,
            "title": title,
            "message": message,
            "uri": uri,
            "line": line,
            "package": clean_text(finding.get("package"), "", 300) if finding.get("package") else "",
            "advisory": clean_text(finding.get("advisory"), "", 300) if finding.get("advisory") else "",
        })

    runs = []
    counts = {}
    for scanner in SCANNERS:
        findings = grouped.get(scanner, [])
        findings.sort(key=lambda item: (
            -SEVERITY_RANK[item["severity"]],
            item["uri"],
            item["line"] or 0,
            item["rule_id"],
            item["title"],
        ))
        if len(findings) > MAX_RESULTS_PER_RUN:
            raise ValueError(
                f"{scanner} produced {len(findings)} located findings; "
                f"the safe per-run limit is {MAX_RESULTS_PER_RUN}. Narrow scanner scope before upload."
            )

        rule_by_id: dict[str, dict[str, Any]] = {}
        for finding in findings:
            current = rule_by_id.get(finding["rule_id"])
            if current is None:
                rule_by_id[finding["rule_id"]] = finding
            elif SEVERITY_RANK[finding["severity"]] > SEVERITY_RANK[current["severity"]]:
                rule_by_id[finding["rule_id"]] = finding

        rule_ids = sorted(rule_by_id)
        rule_indexes = {rule_id: index for index, rule_id in enumerate(rule_ids)}
        rules = []
        for rule_id in rule_ids:
            finding = rule_by_id[rule_id]
            rule = {
                "id": rule_id,
                "name": rule_id[:255],
                "shortDescription": {"text": finding["title"][:1024]},
                "fullDescription": {"text": finding["message"][:1024]},
                "defaultConfiguration": {"level": SARIF_LEVEL[finding["severity"]]},
                "properties": {"tags": ["security", f"scanner/{scanner}"]},
            }
            if finding["advisory"].startswith(("https://", "http://")):
                rule["helpUri"] = finding["advisory"]
            rules.append(rule)

        results = []
        for finding in findings:
            physical = {"artifactLocation": {"uri": finding["uri"]}}
            if finding["line"] is not None:
                physical["region"] = {"startLine": finding["line"]}
            properties = {"scanner": scanner, "severity": finding["severity"]}
            if finding["package"]:
                properties["package"] = finding["package"]
            if finding["advisory"]:
                properties["advisory"] = finding["advisory"]
            fingerprint_input = json.dumps(
                [scanner, finding["rule_id"], finding["uri"], finding["line"], finding["title"]],
                ensure_ascii=True,
                separators=(",", ":"),
            ).encode("utf-8")
            partial_fingerprint = hashlib.sha256(fingerprint_input).hexdigest()
            results.append({
                "ruleId": finding["rule_id"],
                "ruleIndex": rule_indexes[finding["rule_id"]],
                "partialFingerprints": {
                    "primaryLocationLineHash": partial_fingerprint,
                },
                "level": SARIF_LEVEL[finding["severity"]],
                "message": {"text": finding["title"]},
                "locations": [{"physicalLocation": physical}],
                "properties": properties,
            })

        runs.append({
            "tool": {
                "driver": {
                    "name": f"AI DevSecOps Toolkit / {TOOL_NAMES[scanner]}",
                    "informationUri": TOOL_URI,
                    "rules": rules,
                }
            },
            "automationDetails": {"id": f"ai-devsecops-toolkit/{scanner}"},
            "results": results,
        })
        counts[scanner] = len(results)

    sarif = {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": runs}
    summary = {
        "runs": len(runs),
        "results": sum(counts.values()),
        "by_scanner": counts,
        "suppressed_findings_excluded": sum(
            1 for item in report["findings"]
            if isinstance(item, dict) and item.get("exception") is not None
        ),
    }
    return sarif, summary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-json", type=Path, default=Path("reports/security-summary.json"))
    parser.add_argument("--output-sarif", type=Path, default=Path("reports/security-summary.sarif"))
    args = parser.parse_args()

    try:
        report = json.loads(args.input_json.read_text(encoding="utf-8"))
        sarif, summary = build_sarif(report)
        serialized = (json.dumps(sarif, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        compressed_size = len(gzip.compress(serialized, compresslevel=9))
        if compressed_size > MAX_COMPRESSED_BYTES:
            raise ValueError(
                f"Compressed SARIF is {compressed_size} bytes; safe upload limit is "
                f"{MAX_COMPRESSED_BYTES} bytes."
            )
        args.output_sarif.parent.mkdir(parents=True, exist_ok=True)
        args.output_sarif.write_bytes(serialized)
    except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
        print(f"Unable to create complete SARIF report: {exc}", file=sys.stderr)
        return 2

    print(
        f"SARIF 2.1.0 generated: {summary['results']} located findings across "
        f"{summary['runs']} scanner runs."
    )
    print(json.dumps(summary["by_scanner"], sort_keys=True))
    print(f"Suppressed findings excluded: {summary['suppressed_findings_excluded']}")
    print(f"Output: {args.output_sarif}")
    print(f"Compressed size: {compressed_size} bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
