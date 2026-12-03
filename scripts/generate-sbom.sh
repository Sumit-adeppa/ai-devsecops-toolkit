#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
if ! command -v syft >/dev/null 2>&1; then
  echo "Syft is required. Install it from the official Anchore documentation." >&2
  exit 127
fi
mkdir -p reports
syft scan dir:. --exclude './reports/**' -o cyclonedx-json=reports/sbom.cdx.json
python - <<'PY'
import json
from pathlib import Path
data = json.loads(Path("reports/sbom.cdx.json").read_text(encoding="utf-8"))
if data.get("bomFormat") != "CycloneDX":
    raise SystemExit("Invalid SBOM format: expected CycloneDX.")
print(f"SBOM generated: {len(data.get('components', []))} components")
PY
