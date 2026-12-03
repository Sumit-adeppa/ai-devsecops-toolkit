#!/usr/bin/env bash
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
FAILED=0
run_check() {
  local name="$1"; shift
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "[SKIP] $name: '$1' is not installed."
    return
  fi
  echo "[RUN ] $name"
  "$@" || FAILED=1
}
run_check "Semgrep SAST" semgrep scan --config p/default --metrics=off .
run_check "Gitleaks secrets" gitleaks git . --config .gitleaks.toml --redact
run_check "OSV dependency scan" osv-scanner scan source -r .
run_check "Trivy filesystem" trivy fs --scanners vuln,misconfig,secret --severity HIGH,CRITICAL .
run_check "Checkov IaC" checkov -d . --quiet --compact --soft-fail
if command -v zizmor >/dev/null 2>&1; then
  run_check "zizmor workflow audit" zizmor .github/workflows
else
  echo "[SKIP] zizmor workflow audit: zizmor is not installed."
fi
if [[ "$FAILED" -ne 0 ]]; then
  echo "One or more installed security checks reported a failure."
  exit 1
fi
echo "Available local checks completed. Review all SKIP entries; a skipped tool is not a passing scan."
