$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root
if (-not (Get-Command syft -ErrorAction SilentlyContinue)) {
    throw "Syft is required. Install it from the official Anchore documentation."
}
New-Item -ItemType Directory -Force -Path "reports" | Out-Null
syft scan dir:. --exclude "./reports/**" -o cyclonedx-json=reports/sbom.cdx.json
if ($LASTEXITCODE -ne 0) { throw "Syft failed to generate the SBOM." }
$Bom = Get-Content "reports/sbom.cdx.json" -Raw | ConvertFrom-Json
if ($Bom.bomFormat -ne "CycloneDX") { throw "Invalid SBOM format: expected CycloneDX." }
Write-Host "SBOM generated: $($Bom.components.Count) components"
