#!/usr/bin/env python3
"""Normalize supported security scanner JSON reports into one reviewable summary.

Only metadata is copied into the normalized report. Secret values, matched lines,
tokens, and other scanner-specific sensitive fields are deliberately excluded.
"""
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
SEVERITY_NAMES = {"INFORMATIONAL": "INFO", "INFORMATION": "INFO", "WARNING": "MEDIUM"}
SECRET_FIELDS = {"secret", "match", "line", "email", "author", "raw", "token", "password"}


def text(value: Any, default: str = "") -> str:
    if value is None:
        return default
    if isinstance(value, (str, int, float)):
        return str(value)
    return default


def severity(value: Any, default: str = "MEDIUM") -> str:
    raw = text(value).upper().replace("SEVERITY.", "").strip()
    raw = SEVERITY_NAMES.get(raw, raw)
    return raw if raw in RANK else default


def location_path(value: Any) -> str:
    if isinstance(value, dict):
        return text(value.get("path") or value.get("uri") or value.get("file"))
    return text(value)


def add_finding(out: list[dict[str, Any]], scanner: str, rule: Any, level: Any,
                title: Any, message: Any, path: Any = "", line: Any = None,
                package: Any = "", advisory: Any = "", fingerprint: Any = "") -> None:
    out.append({
        "scanner": scanner,
        "rule_id": text(rule, "unspecified"),
        "severity": severity(level),
        "title": text(title, "Security finding"),
        "message": text(message, text(title, "Security finding"))[:2000],
        "path": location_path(path),
        "line": line if isinstance(line, int) and line > 0 else None,
        "package": text(package),
        "advisory": text(advisory),
        "fingerprint": text(fingerprint),
    })


def parse_sarif(data: dict[str, Any], scanner: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for run in data.get("runs", []):
        for item in run.get("results", []):
            locations = item.get("locations") or []
            physical = (locations[0].get("physicalLocation", {}) if locations else {})
            artifact = physical.get("artifactLocation", {})
            region = physical.get("region", {})
            add_finding(
                findings, scanner, item.get("ruleId"), item.get("level"),
                item.get("message", {}).get("text"), item.get("message", {}).get("text"),
                artifact.get("uri"), region.get("startLine"),
            )
    return findings


def parse_semgrep(data: Any) -> list[dict[str, Any]]:
    findings = []
    for item in (data.get("results", []) if isinstance(data, dict) else []):
        extra = item.get("extra", {})
        start = item.get("start", {})
        metadata = extra.get("metadata", {})
        add_finding(findings, "semgrep", item.get("check_id"),
                    extra.get("severity"), item.get("check_id"),
                    extra.get("message"), item.get("path"), start.get("line"),
                    advisory=metadata.get("cwe") or metadata.get("owasp"))
    return findings


def parse_gitleaks(data: Any) -> list[dict[str, Any]]:
    findings = []
    items = data if isinstance(data, list) else data.get("findings", [])
    for item in items:
        add_finding(findings, "gitleaks", item.get("RuleID") or item.get("rule"),
                    "HIGH", item.get("Description") or item.get("RuleID"),
                    item.get("Description"), item.get("File"),
                    item.get("StartLine"), fingerprint=item.get("Fingerprint"))
    return findings


def cvss_severity(vulnerability: dict[str, Any]) -> str:
    database = vulnerability.get("database_specific", {})
    value = database.get("severity") if isinstance(database, dict) else None
    if value:
        return severity(value)
    for entry in vulnerability.get("severity", []) or []:
        score = text(entry.get("score"))
        match = re.search(r"(?:^|/)([0-9]+(?:\\.[0-9]+)?)(?:/|$)", score)
        if not match:
            match = re.fullmatch(r"([0-9]+(?:\\.[0-9]+)?)", score)
        if match:
            number = float(match.group(1))
            return "CRITICAL" if number >= 9 else "HIGH" if number >= 7 else "MEDIUM" if number >= 4 else "LOW"
    return "MEDIUM"


def parse_osv(data: Any) -> list[dict[str, Any]]:
    findings = []
    if not isinstance(data, dict):
        return findings
    for result in data.get("results", []):
        source = result.get("source", {})
        source_path = source.get("path", "") if isinstance(source, dict) else ""
        for package_entry in result.get("packages", []):
            package = package_entry.get("package", {})
            package_name = package.get("name", "")
            package_version = package.get("version", "")
            for vuln in package_entry.get("vulnerabilities", []):
                add_finding(findings, "osv", vuln.get("id"),
                            cvss_severity(vuln), vuln.get("summary") or vuln.get("id"),
                            vuln.get("details") or vuln.get("summary"),
                            source_path, package=package_name + (("@" + package_version) if package_version else ""),
                            advisory=vuln.get("id"))
    return findings


def parse_trivy(data: Any) -> list[dict[str, Any]]:
    findings = []
    if not isinstance(data, dict):
        return findings
    for result in data.get("Results", []) or []:
        target = result.get("Target", "")
        for item in result.get("Vulnerabilities", []) or []:
            add_finding(findings, "trivy", item.get("VulnerabilityID"),
                        item.get("Severity"), item.get("Title") or item.get("VulnerabilityID"),
                        item.get("Description") or item.get("Title"), target,
                        package=item.get("PkgName", "") + (("@" + item.get("InstalledVersion", "")) if item.get("InstalledVersion") else ""),
                        advisory=item.get("PrimaryURL") or item.get("VulnerabilityID"))
        for item in result.get("Misconfigurations", []) or []:
            add_finding(findings, "trivy", item.get("ID"),
                        item.get("Severity"), item.get("Title") or item.get("ID"),
                        item.get("Message") or item.get("Description"), target)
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
    items = data if isinstance(data, list) else data.get("findings", data.get("results", [])) if isinstance(data, dict) else []
    for item in items:
        location = item.get("location") or {}
        if isinstance(item.get("locations"), list) and item["locations"]:
            location = item["locations"][0]
        path = location.get("path") or location.get("file") or location.get("uri")
        line = location.get("line") or location.get("start_line")
        add_finding(findings, "zizmor", item.get("audit") or item.get("rule_id") or item.get("ruleId"),
                    item.get("severity"), item.get("title") or item.get("audit"),
                    item.get("message") or item.get("description"),
                    path, line)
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
    threshold = severity(data.get("fail_on", "HIGH"))
    exceptions = data.get("allowlist", [])
    errors = []
    if not isinstance(exceptions, list):
        return threshold, [], ["policy allowlist must be an array"]
    today = date.today()
    valid = []
    for index, item in enumerate(exceptions):
        if not isinstance(item, dict):
            errors.append(f"allowlist entry {index + 1} must be an object")
            continue
        required = ("scanner", "rule_id", "path", "reason", "expires_on")
        missing = [key for key in required if not text(item.get(key)).strip()]
        if missing:
            errors.append(f"allowlist entry {index + 1} is missing: {', '.join(missing)}")
            continue
        try:
            expiry = date.fromisoformat(item["expires_on"])
        except ValueError:
            errors.append(f"allowlist entry {index + 1} has invalid expires_on date")
            continue
        if expiry < today:
            errors.append(f"allowlist entry {index + 1} expired on {expiry.isoformat()}")
            continue
        if item["scanner"] not in SCANNERS:
            errors.append(f"allowlist entry {index + 1} uses unknown scanner {item['scanner']}")
            continue
        valid.append(item)
    return threshold, valid, errors


def build_report(input_dir: Path, policy_path: Path, require_all: bool) -> tuple[dict[str, Any], int]:
    threshold, exceptions, policy_errors = load_policy(policy_path)
    all_findings: list[dict[str, Any]] = []
    scanner_status: dict[str, dict[str, Any]] = {}
    missing = []
    invalid = []
    for scanner in SCANNERS:
        path = input_dir / f"{scanner}.json"
        if not path.is_file():
            scanner_status[scanner] = {"status": "missing", "findings": 0}
            missing.append(scanner)
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            parsed = PARSERS[scanner](data)
            scanner_status[scanner] = {"status": "available", "findings": len(parsed)}
            all_findings.extend(parsed)
        except (json.JSONDecodeError, OSError, TypeError, AttributeError) as exc:
            scanner_status[scanner] = {"status": "invalid", "findings": 0, "error": str(exc)}
            invalid.append(scanner)

    today = date.today()
    suppressed = 0
    for finding in all_findings:
        finding["exception"] = None
        for exception in exceptions:
            if all(finding.get(key) == exception.get(key) for key in ("scanner", "rule_id", "path")):
                finding["exception"] = {
                    "reason": exception["reason"],
                    "expires_on": exception["expires_on"],
                }
                suppressed += 1
                break

    counts = Counter(f["severity"] for f in all_findings)
    active = [f for f in all_findings if f["exception"] is None]
    threshold_rank = RANK[threshold]
    blocking = [f for f in active if RANK[f["severity"]] >= threshold_rank]
    errors = policy_errors[:]
    if require_all and missing:
        errors.append("missing scanner reports: " + ", ".join(missing))
    if invalid:
        errors.append("invalid scanner reports: " + ", ".join(invalid))

    report = {
        "schema_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "policy": {"fail_on": threshold, "exceptions_active": len(exceptions)},
        "scanners": scanner_status,
        "summary": {
            "total_findings": len(all_findings),
            "active_findings": len(active),
            "suppressed_findings": suppressed,
            "blocking_findings": len(blocking),
            "by_severity": {key: counts.get(key, 0) for key in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")},
        },
        "errors": errors,
        "findings": all_findings,
    }
    status = 2 if errors else 1 if blocking else 0
    return report, status


def markdown_report(report: dict[str, Any]) -> str:
    summary = report["summary"]
    lines = [
        "# Consolidated security findings",
        "",
        f"- Generated: {report['generated_at']}",
        f"- Policy threshold: **{report['policy']['fail_on']}**",
        f"- Total findings: **{summary['total_findings']}**",
        f"- Active findings: **{summary['active_findings']}**",
        f"- Suppressed by unexpired exact-match exceptions: **{summary['suppressed_findings']}**",
        f"- Blocking findings: **{summary['blocking_findings']}**",
        "",
        "## Severity summary",
        "",
        "| Severity | Findings |",
        "|---|---:|",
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
        for finding in sorted(report["findings"], key=lambda x: (-RANK[x["severity"]], x["scanner"], x["path"], x["rule_id"])):
            location = finding["path"] or "(not supplied)"
            if finding["line"]:
                location += f":{finding['line']}"
            title = finding["title"].replace("|", "\\|").replace("\n", " ")
            exception = finding["exception"]["expires_on"] if finding["exception"] else ""
            lines.append(f"| {finding['severity']} | {finding['scanner']} | {finding['rule_id']} | {location} | {title} | {exception} |")
    if report["errors"]:
        lines.extend(["", "## Report errors", ""])
        lines.extend(f"- {error}" for error in report["errors"])
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-dir", type=Path, default=Path("reports/raw"))
    parser.add_argument("--policy", type=Path, default=Path("config/security-policy.json"))
    parser.add_argument("--output-json", type=Path, default=Path("reports/security-summary.json"))
    parser.add_argument("--output-markdown", type=Path, default=Path("reports/security-summary.md"))
    parser.add_argument("--require-all", action="store_true", help="Fail if any expected scanner report is missing.")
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
