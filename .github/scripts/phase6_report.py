#!/usr/bin/env python3
"""Produce aggregate-only DAST/API summaries without URLs, payloads or findings text."""
from __future__ import annotations

import argparse
import json
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path


def zap_summary(source: Path) -> dict:
    data = json.loads(source.read_text(encoding="utf-8"))
    sites = data.get("site") if isinstance(data, dict) else None
    if not isinstance(sites, list):
        raise ValueError("ZAP report must contain a site array.")
    risks: Counter[str] = Counter()
    alert_count = 0
    for site in sites:
        if not isinstance(site, dict) or not isinstance(site.get("alerts", []), list):
            raise ValueError("ZAP report contains an invalid site/alerts structure.")
        for alert in site.get("alerts", []):
            if not isinstance(alert, dict):
                raise ValueError("ZAP alerts must be objects.")
            code = str(alert.get("riskcode", "unknown"))
            label = {"0": "informational", "1": "low", "2": "medium", "3": "high"}.get(code, "unknown")
            risks[label] += 1
            alert_count += 1
    return {
        "report_type": "zap_passive_baseline",
        "sites_scanned": len(sites),
        "alerts_total": alert_count,
        "alerts_by_risk": {key: risks.get(key, 0) for key in ("high", "medium", "low", "informational", "unknown")},
        "details_omitted": True,
    }


def junit_summary(source: Path) -> dict:
    raw = source.read_text(encoding="utf-8")
    if "<!DOCTYPE" in raw.upper() or "<!ENTITY" in raw.upper():
        raise ValueError("DTD and entity declarations are not accepted in JUnit reports.")
    root = ET.fromstring(raw)
    suites = [root] if root.tag == "testsuite" else list(root.iter("testsuite")) if root.tag == "testsuites" else []
    if not suites:
        raise ValueError("JUnit report must have testsuite or testsuites root.")
    counts = Counter()
    for suite in suites:
        for name in ("tests", "failures", "errors", "skipped"):
            raw_count = suite.attrib.get(name, "0")
            if not raw_count.isdigit():
                raise ValueError(f"JUnit {name} count must be a non-negative integer.")
            counts[name] += int(raw_count)
    return {
        "report_type": "schemathesis_junit",
        "suites": len(suites),
        "tests": counts["tests"],
        "failures": counts["failures"],
        "errors": counts["errors"],
        "skipped": counts["skipped"],
        "details_omitted": True,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=("zap", "junit"))
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        summary = zap_summary(args.input) if args.kind == "zap" else junit_summary(args.input)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(summary, indent=2))
    except (OSError, UnicodeError, json.JSONDecodeError, ET.ParseError, ValueError) as exc:
        print(f"Unable to sanitize Phase 6 report: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
