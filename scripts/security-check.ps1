$ErrorActionPreference = "Continue"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root
$Failed = $false
function Invoke-Scanner([string]$Name, [string]$Command, [string[]]$Arguments) {
    if (-not (Get-Command $Command -ErrorAction SilentlyContinue)) {
        Write-Host "[SKIP] $Name : '$Command' is not installed."
        return
    }
    Write-Host "[RUN ] $Name"
    & $Command @Arguments
    if ($LASTEXITCODE -ne 0) { $script:Failed = $true }
}
Invoke-Scanner "Semgrep SAST" "semgrep" @("scan", "--config", "p/default", "--error", "--metrics=off", ".")
Invoke-Scanner "Gitleaks secrets" "gitleaks" @("git", ".", "--config", ".gitleaks.toml", "--redact")
$DependencyFiles = Get-ChildItem -Path . -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.FullName -notmatch '[\\\\/]\.git[\\\\/]' -and $_.Name -in @('go.mod','package-lock.json','npm-shrinkwrap.json','yarn.lock','pnpm-lock.yaml','pom.xml','build.gradle','build.gradle.kts','requirements.txt','poetry.lock','Pipfile.lock','Cargo.lock') }
if ($DependencyFiles) {
    Invoke-Scanner "OSV dependency scan" "osv-scanner" @("scan", "source", "-r", ".")
} else {
    Write-Host "[SKIP] OSV dependency scan : no supported dependency manifests found."
}
Invoke-Scanner "Trivy filesystem" "trivy" @("fs", "--scanners", "vuln,misconfig,secret", "--severity", "HIGH,CRITICAL", "--exit-code", "1", ".")
Invoke-Scanner "Checkov IaC" "checkov" @("-d", ".", "--quiet", "--compact", "--soft-fail")
Invoke-Scanner "zizmor workflow audit" "zizmor" @(".github/workflows")
if ($Failed) {
    Write-Error "One or more installed security checks reported a failure."
    exit 1
}
Write-Host "Available local checks completed. Review all SKIP entries; a skipped tool is not a passing scan."
