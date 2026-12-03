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
run_check "Semgrep SAST" semgrep scan --config p/default --error --metrics=off .
run_check "Gitleaks secrets" gitleaks git . --config .gitleaks.toml --redact
if find . -type f \\( -name 'go.mod' -o -name 'package-lock.json' -o -name 'npm-shrinkwrap.json' -o -name 'yarn.lock' -o -name 'pnpm-lock.yaml' -o -name 'pom.xml' -o -name 'build.gradle' -o -name 'build.gradle.kts' -o -name 'requirements.txt' -o -name 'poetry.lock' -o -name 'Pipfile.lock' -o -name 'Cargo.lock' \\) -not -path './.git/*' | grep -q .; then
  run_check "OSV dependency scan" osv-scanner scan source -r .
else
  echo "[SKIP] OSV dependency scan: no supported dependency manifests found."
fi
run_check "Trivy filesystem" trivy fs --scanners vuln,misconfig,secret --severity HIGH,CRITICAL --exit-code 1 .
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
