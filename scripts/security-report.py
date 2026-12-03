#!/usr/bin/env python3
"""Build a privacy-conscious consolidated report from security scanner JSON."""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

SCANNERS = ("semgrep", "gitleaks", "osv", "trivy", "checkov", "zizmor")
RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
SEVERITY_NAMES = {
    "ERROR": "HIGH", "WARNING": "MEDIUM", "NOTE": "INFO", "NONE": "INFO",
    "INFORMATIONAL": "INFO", "INFORMATION": "INFO",
}


def scalar(value: Any, default: str = "") -> str:
    return str(value) if isinstance(value, (str, int, float)) else default


def severity(value: Any, default: str = "MEDIUM") -> str:
    raw = scalar(value).upper().replace("SEVERITY.", "").strip()
    raw = SEVERITY_NAMES.get(raw, raw)
    return raw if raw in RANK else default


def normalize_path(value: Any) -> str:
    raw = scalar(value).replace("\\", "/")
    if not raw:
        return ""
    path = Path(raw)
    if path.is_absolute():
        try:
            raw = path.resolve().relative_to(Path.cwd().resolve()).as_posix()
        except (OSError, ValueError):
            # OSV runs on a different Actions runner than the aggregation job.
            # Recover the repository-relative suffix from the checkout directory.
            parts = path.parts
            repo_name = Path.cwd().name
            matches = [index for index, part in enumerate(parts) if part == repo_name]
            raw = Path(*parts[matches[-1] + 1:]).as_posix() if matches and matches[-1] + 1 < len(parts) else path.as_posix()
    while raw.startswith("./"):
        raw = raw[2:]
    return raw


def add_finding(out: list[dict[str, Any]], scanner: str, rule: Any, level: Any,
                title: Any, message: Any, path: Any = "", line: Any = None,
                package: Any = "", advisory: Any = "", fingerprint: Any = "") -> None:
    out.append({
        "scanner": scanner,
        "rule_id": scalar(rule, "unspecified"),
        "severity": severity(level),
        "title": scalar(title, "Security finding")[:300],
        "message": scalar(message, scalar(title, "Security finding"))[:1200],
        "path": normalize_path(path),
        "line": line if isinstance(line, int) and line > 0 else None,
        "package": scalar(package)[:300],
        "advisory": scalar(advisory)[:300],
        "fingerprint": scalar(fingerprint)[:300],
    })


def parse_sarif(data: dict[str, Any], scanner: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for run in data.get("runs", []):
        for item in run.get("results", []):
            locations = item.get("locations") or []
            physical = locations[0].get("physicalLocation", {}) if locations else {}
            artifact = physical.get("artifactLocation", {})
            region = physical.get("region", {})
            message = item.get("message", {})
            add_finding(
                findings, scanner, item.get("ruleId"), item.get("level"),
                message.get("text"), message.get("text"), artifact.get("uri"),
                region.get("startLine"),
            )
    return findings


def parse_semgrep(data: Any) -> list[dict[str, Any]]:
    findings = []
    for item in data.get("results", []) if isinstance(data, dict) else []:
        extra = item.get("extra", {})
        metadata = extra.get("metadata", {})
        add_finding(findings, "semgrep", item.get("check_id"),
                    extra.get("severity"), item.get("check_id"), extra.get("message"),
                    item.get("path"), item.get("start", {}).get("line"),
                    advisory=metadata.get("cwe") or metadata.get("owasp"))
    return findings


def parse_gitleaks(data: Any) -> list[dict[str, Any]]:
    findings = []
    items = data if isinstance(data, list) else data.get("findings", []) if isinstance(data, dict) else []
    for item in items:
        # Never copy Secret, Match, line contents, or author identity fields.
        add_finding(findings, "gitleaks", item.get("RuleID") or item.get("rule"),
                    "HIGH", item.get("Description") or item.get("RuleID"),
                    item.get("Description"), item.get("File"), item.get("StartLine"),
                    fingerprint=item.get("Fingerprint"))
    return findings


def cvss_severity(vulnerability: dict[str, Any]) -> str:
    database = vulnerability.get("database_specific", {})
    if isinstance(database, dict) and database.get("severity"):
        return severity(database["severity"])
    for entry in vulnerability.get("severity", []) or []:
        score = scalar(entry.get("score")).strip()
        if re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", score):
            number = float(score)
            return "CRITICAL" if number >= 9 else "HIGH" if number >= 7 else "MEDIUM" if number >= 4 else "LOW"
    # OSV commonly provides a CVSS vector rather than a base score. Do not
    # silently downgrade an unscored vulnerability; require triage at HIGH.
    return "HIGH"


def parse_osv(data: Any) -> list[dict[str, Any]]:
    findings = []
    if not isinstance(data, dict):
        return findings
    for result in data.get("results", []):
        source = result.get("source", {})
        source_path = source.get("path", "") if isinstance(source, dict) else ""
        for package_entry in result.get("packages", []):
            package = package_entry.get("package", {})
            name = scalar(package.get("name"))
            version = scalar(package.get("version"))
            for vuln in package_entry.get("vulnerabilities", []):
                add_finding(findings, "osv", vuln.get("id"),
                            cvss_severity(vuln), vuln.get("summary") or vuln.get("id"),
                            vuln.get("details") or vuln.get("summary"), source_path,
                            package=name + (("@" + version) if version else ""),
                            advisory=vuln.get("id"))
    return findings


def parse_trivy(data: Any) -> list[dict[str, Any]]:
    findings = []
    if not isinstance(data, dict):
        return findings
    for result in data.get("Results", []) or []:
        target = result.get("Target", "")
        for item in result.get("Vulnerabilities", []) or []:
            package = scalar(item.get("PkgName"))
            version = scalar(item.get("InstalledVersion"))
            add_finding(findings, "trivy", item.get("VulnerabilityID"),
                        item.get("Severity"), item.get("Title") or item.get("VulnerabilityID"),
                        item.get("Description") or item.get("Title"), target,
                        package=package + (("@" + version) if version else ""),
                        advisory=item.get("PrimaryURL") or item.get("VulnerabilityID"))
        for item in result.get("Misconfigurations", []) or []:
            add_finding(findings, "trivy", item.get("ID"), item.get("Severity"),
                        item.get("Title") or item.get("ID"),
                        item.get("Message") or item.get("Description"), target)
        for item in result.get("Secrets", []) or []:
            # Do not include Trivy's Match or Code fields in the normalized report.
            add_finding(findings, "trivy", item.get("RuleID") or item.get("Category"),
                        item.get("Severity"), item.get("Title") or item.get("Category"),
                        item.get("Title") or item.get("Category"), target)
    return findings


def parse_checkov(data: Any) -> list[dict[str, Any]]:
    findings = []
    if not isinstance(data, dict):
        return findings
    results = data.get("results", {})
    failed = results.get("failed_checks", []) if isinstance(results, dict) else []
    for item in failed:
        line_range = item.get("file_line_range") or []
        line = line_range[0] if line_range and isinstance(line_range[0], int) else None
        add_finding(findings, "checkov", item.get("check_id"),
                    item.get("severity") or "MEDIUM",
                    item.get("check_name") or item.get("check_id"),
                    item.get("check_name") or item.get("description"),
                    item.get("file_path"), line)
    return findings


def parse_zizmor(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, dict) and "runs" in data:
        return parse_sarif(data, "zizmor")
    findings = []
    items = data if isinstance(data, list) else []
    for item in items:
        locations = item.get("locations") or []
        path = ""
        line = None
        if locations:
            location = locations[0]
            symbolic = location.get("symbolic", {}).get("key", {}).get("Local", {})
            concrete = location.get("concrete", {}).get("location", {})
            path = symbolic.get("verbatim_path", "")
            row = concrete.get("start_point", {}).get("row")
            line = row + 1 if isinstance(row, int) else None
        determinations = item.get("determinations", {})
        add_finding(findings, "zizmor", item.get("ident"),
                    determinations.get("severity"), item.get("ident"),
                    item.get("desc"), path, line, advisory=item.get("url"))
    return findings


PARSERS = {
    "semgrep": parse_semgrep,
    "gitleaks": parse_gitleaks,
    "osv": parse_osv,
    "trivy": parse_trivy,
    "checkov": parse_checkov,
    "zizmor": parse_zizmor,
}


def load_policy(path: Path) -> tuple[str, list[dict[str, Any]], list[str]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        return "HIGH", [], ["policy must be a JSON object"]
    requested = scalar(data.get("fail_on", "HIGH")).upper()
    errors: list[str] = []
    if requested not in RANK:
        errors.append("policy fail_on must be one of INFO, LOW, MEDIUM, HIGH, CRITICAL")
        requested = "HIGH"
    exceptions = data.get("allowlist", [])
    if not isinstance(exceptions, list):
        return requested, [], errors + ["policy allowlist must be an array"]
    valid: list[dict[str, Any]] = []
    for index, item in enumerate(exceptions):
        prefix = f"allowlist entry {index + 1}"
        if not isinstance(item, dict):
            errors.append(f"{prefix} must be an object")
            continue
        required = ("scanner", "rule_id", "path", "reason", "expires_on")
        missing = [key for key in required if not isinstance(item.get(key), str) or not item[key].strip()]
        if missing:
            errors.append(f"{prefix} is missing or has a non-string value: {', '.join(missing)}")
            continue
        if item["scanner"] not in SCANNERS:
            errors.append(f"{prefix} uses an unsupported scanner")
            continue
        if "*" in item["rule_id"] or "*" in item["path"] or Path(item["path"]).is_absolute() or ".." in Path(item["path"]).parts:
            errors.append(f"{prefix} must use an exact rule_id and repository-relative path")
            continue
        try:
            expiry = date.fromisoformat(item["expires_on"])
            if expiry.isoformat() != item["expires_on"]:
                raise ValueError("date must use YYYY-MM-DD")
        except (TypeError, ValueError):
            errors.append(f"{prefix} has invalid expires_on; use YYYY-MM-DD")
            continue
        if expiry < date.today():
            errors.append(f"{prefix} expired on {expiry.isoformat()}")
            continue
        valid.append(item)
    return requested, valid, errors


def build_report(input_dir: Path, policy_path: Path, require_all: bool) -> tuple[dict[str, Any], int]:
    threshold, exceptions, errors = load_policy(policy_path)
    findings: list[dict[str, Any]] = []
    scanner_status: dict[str, dict[str, Any]] = {}
    missing: list[str] = []
    invalid: list[str] = []
    for scanner in SCANNERS:
        source = input_dir / f"{scanner}.json"
        if not source.is_file():
            scanner_status[scanner] = {"status": "missing", "findings": 0}
            missing.append(scanner)
            continue
        try:
            parsed = PARSERS[scanner](json.loads(source.read_text(encoding="utf-8")))
            scanner_status[scanner] = {"status": "available", "findings": len(parsed)}
            findings.extend(parsed)
        except (json.JSONDecodeError, OSError, TypeError, AttributeError, ValueError) as exc:
            scanner_status[scanner] = {"status": "invalid", "findings": 0, "error": str(exc)[:300]}
            invalid.append(scanner)

    suppressed = 0
    for finding in findings:
        finding["exception"] = None
        for exception in exceptions:
            if all(finding.get(key) == exception.get(key) for key in ("scanner", "rule_id", "path")):
                finding["exception"] = {"reason": exception["reason"], "expires_on": exception["expires_on"]}
                suppressed += 1
                break

    active = [item for item in findings if item["exception"] is None]
    blocking = [item for item in active if RANK[item["severity"]] >= RANK[threshold]]
    if require_all and missing:
        errors.append("missing scanner reports: " + ", ".join(missing))
    if invalid:
        errors.append("invalid scanner reports: " + ", ".join(invalid))
    counts = Counter(item["severity"] for item in findings)
    report = {
        "schema_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "policy": {"fail_on": threshold, "exceptions_active": len(exceptions)},
        "scanners": scanner_status,
        "summary": {
            "total_findings": len(findings),
            "active_findings": len(active),
            "suppressed_findings": suppressed,
            "blocking_findings": len(blocking),
            "by_severity": {level: counts.get(level, 0) for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")},
        },
        "errors": errors,
        "findings": findings,
    }
    return report, 2 if errors else 1 if blocking else 0


def cell(value: Any) -> str:
    return scalar(value).replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def markdown_report(report: dict[str, Any]) -> str:
    summary = report["summary"]
    lines = [
        "# Consolidated security findings", "",
        f"- Generated: {report['generated_at']}",
        f"- Blocking threshold: **{report['policy']['fail_on']}**",
        f"- Total findings: **{summary['total_findings']}**",
        f"- Active findings: **{summary['active_findings']}**",
        f"- Suppressed by exact-match, unexpired exceptions: **{summary['suppressed_findings']}**",
        f"- Blocking findings: **{summary['blocking_findings']}**", "",
        "## Severity summary", "", "| Severity | Findings |", "|---|---:|",
    ]
    for level, count in summary["by_severity"].items():
        lines.append(f"| {level} | {count} |")
    lines.extend(["", "## Scanner status", "", "| Scanner | Status | Findings |", "|---|---|---:|"])
    for scanner, status in report["scanners"].items():
        lines.append(f"| {scanner} | {status['status']} | {status['findings']} |")
    lines.extend(["", "## Findings", ""])
    if not report["findings"]:
        lines.append("No findings were reported by the available scanner reports.")
    else:
        lines.extend(["| Severity | Scanner | Rule / Advisory | Location | Title | Exception |",
                      "|---|---|---|---|---|---|"])
        ordered = sorted(report["findings"], key=lambda item: (-RANK[item["severity"]], item["scanner"], item["path"], item["rule_id"]))
        for finding in ordered:
            location = finding["path"] or "(not supplied)"
            if finding["line"]:
                location += f":{finding['line']}"
            exception = finding["exception"]["expires_on"] if finding["exception"] else ""
            lines.append("| " + " | ".join(cell(value) for value in (
                finding["severity"], finding["scanner"], finding["rule_id"],
                location, finding["title"], exception
            )) + " |")
    if report["errors"]:
        lines.extend(["", "## Report errors", ""])
        lines.extend(f"- {cell(error)}" for error in report["errors"])
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-dir", type=Path, default=Path("reports/raw"))
    parser.add_argument("--policy", type=Path, default=Path("config/security-policy.json"))
    parser.add_argument("--output-json", type=Path, default=Path("reports/security-summary.json"))
    parser.add_argument("--output-markdown", type=Path, default=Path("reports/security-summary.md"))
    parser.add_argument("--require-all", action="store_true")
    args = parser.parse_args()
    try:
        report, status = build_report(args.input_dir, args.policy, args.require_all)
    except (OSError, json.JSONDecodeError, KeyError, TypeError) as exc:
        print(f"Unable to build security report: {exc}", file=sys.stderr)
        return 2
    args.output_json.parent.mkdir(parents=True, exist_ok=True)
    args.output_markdown.parent.mkdir(parents=True, exist_ok=True)
    args.output_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    args.output_markdown.write_text(markdown_report(report), encoding="utf-8")
    print(markdown_report(report))
    return status


if __name__ == "__main__":
    raise SystemExit(main())
