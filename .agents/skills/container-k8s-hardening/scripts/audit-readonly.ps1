# Read-Only A0 Observe Audit Script for Layers L1-L7 + AI (Windows PowerShell)
# Usage: .\audit-readonly.ps1 [-RepoPath .] [-Namespace <ns>] [-Layer <L1..L7|AI>] [-JsonOut <path>]
param(
  [string]$RepoPath = ".",
  [string]$Namespace = "",
  [string]$Layer = "",
  [string]$JsonOut = ""
)

$ErrorActionPreference = "Continue"
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$nodeAuditor = Join-Path $scriptDir "audit-l1-l7.mjs"

Write-Output "=== A0 READ-ONLY DEVSECOPS L1-L7 + AI AUDIT ($((Get-Date).ToUniversalTime().ToString('o'))) ==="

if ((Test-Path $RepoPath) -and (Test-Path $nodeAuditor) -and (Get-Command node -ErrorAction SilentlyContinue)) {
  $nodeArgs = @($nodeAuditor, $RepoPath)
  if ($Layer) { $nodeArgs += @("--layer", $Layer) }
  if ($JsonOut) { $nodeArgs += @("--json-out", $JsonOut) }
  & node @nodeArgs
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} elseif (Test-Path $RepoPath) {
  Write-Output "`n[Fallback] node not available; running basic GitHub Actions & Dockerfile checks..."
  $wfDir = Join-Path $RepoPath ".github\workflows"
  if (Test-Path $wfDir) {
    Get-ChildItem $wfDir -Filter "*.y*ml" | ForEach-Object {
      Select-String -Path $_.FullName -Pattern 'uses:\s*[^@]+@(v\d|main|master)' | ForEach-Object {
        Write-Output "  [HYPOTHESIS K8S-L2-01] Unpinned action: $($_.Filename):$($_.LineNumber) (source withheld)"
      }
    }
  }
  Get-ChildItem $RepoPath -Recurse -Filter "Dockerfile*" -ErrorAction SilentlyContinue | Where-Object { $_.FullName -notmatch 'node_modules' } | ForEach-Object {
    $txt = Get-Content $_.FullName -Raw
    if ($txt -notmatch 'USER\s+(?!root)\S+') { Write-Output "  [HYPOTHESIS K8S-L1-01] Missing non-root USER in $($_.FullName)" }
    if ($txt -notmatch 'HEALTHCHECK\b') { Write-Output "  [INFO K8S-L1-01] Missing HEALTHCHECK in $($_.FullName)" }
  }
}

if ($env:DEVSECOPS_LIVE_CLUSTER_APPROVED -ne '1') {
  Write-Output '[Live Cluster A0 Check] Skipped: separate operator authorization required.'
  exit 0
}

if (Get-Command kubectl -ErrorAction SilentlyContinue) {
  $ctx = kubectl config current-context 2>$null
  if ($ctx -and $ctx -ceq $env:DEVSECOPS_APPROVED_KUBE_CONTEXT) {
    $nsFlag = if ($Namespace) { @("-n", $Namespace) } else { @("-A") }
    Write-Output "`n[Live Cluster A0 Check: context=$ctx]"
    Write-Output "  [L4] Namespace Pod Security Admission labels:"
    kubectl --context $ctx get ns -o custom-columns="NAME:.metadata.name,ENFORCE:.metadata.labels.pod-security\.kubernetes\.io/enforce,WARN:.metadata.labels.pod-security\.kubernetes\.io/warn" 2>$null
    Write-Output "  [L6] NetworkPolicies:"
    kubectl --context $ctx get networkpolicy @nsFlag 2>$null
    Write-Output "  [L7] ValidatingAdmissionPolicies & IngressClasses:"
    kubectl --context $ctx get validatingadmissionpolicies,ingressclass 2>$null
  } else {
    Write-Output "`n[Live Cluster A0 Check] Skipped: no active kubectl context configured."
  }
} else {
  Write-Output "`n[Live Cluster A0 Check] Skipped: kubectl not found on PATH."
}
