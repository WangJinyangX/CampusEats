# The dated raw responses are part of candidate evidence; a missing/partial service result fails closed.
param([Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{40}$')][string]$Revision)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if ((& git -C $root rev-parse HEAD) -cne $Revision) { throw 'Dependency evidence must match this checkout.' }
$out = Join-Path $root '.local/security/resolved'
$bom = Join-Path $out 'maven.cdx.json'
if (Test-Path -LiteralPath $bom) { throw 'Refusing to overwrite an existing dated resolution.' }
[void][IO.Directory]::CreateDirectory($out)
Push-Location $root
try {
  $prefixProof = @()
  if ($env:GITHUB_ACTIONS -eq 'true') {
    if (-not $env:CAMPUSEATS_MAVEN_PREFIX_PRIVATE) { throw 'Missing run-private original Maven Central snapshots.' }
    $prefixProof = @('--prefix-private',$env:CAMPUSEATS_MAVEN_PREFIX_PRIVATE,'--prefix-public-output',(Join-Path $out 'verified-public-maven-prefixes.json'),'--run',$env:GITHUB_RUN_ID,'--attempt',$env:GITHUB_RUN_ATTEMPT)
  }
  & python3 scripts/verification/actual_maven_inputs.py --repo .local/ci-build-inputs/repository --log .local/security/resolved/real-maven-verify.log --bom $bom --receipt (Join-Path $out 'maven-executed-goals.json') --sha $Revision @prefixProof
  if ($LASTEXITCODE -ne 0) { throw 'Could not prove every active Maven goal and actual resolved artifact.' }
  $gate = $false
  $toolBom = Join-Path $out 'maven-launcher.cdx.json'
  & python3 scripts/verification/maven_toolchain.py inventory --home $env:CAMPUSEATS_MAVEN_HOME --log (Join-Path $out 'real-maven-verify.log') --sha $Revision --out $toolBom
  if ($LASTEXITCODE -ne 0) { throw 'Host Maven distribution differs from what actually ran.' }
  & python3 -B -m unittest discover -s scripts/tests -p 'test_maven*.py'
  if ($LASTEXITCODE -ne 0) { $gate=$true }
  & python3 -B scripts/verification/maven_binary_scope.py --resolver-bom $bom --launcher-bom $toolBom --repo .local/ci-build-inputs/repository --home $env:CAMPUSEATS_MAVEN_HOME --goals (Join-Path $out 'maven-executed-goals.json') --application campuseats-server/target/campuseats-server.jar --workspace . --sha $Revision --output (Join-Path $out 'actual-maven-binary-scope.json')
  if ($LASTEXITCODE -ne 0) { $gate=$true }
  & python3 scripts/verification/audit_maven_advisories.py $toolBom (Join-Path $out 'maven-launcher-advisories')
  if ($LASTEXITCODE -ne 0) { $gate=$true }
  foreach ($app in 'admin','client') {
    $prefix = "frontend/$app"
    $sbom = Join-Path $out "$app-installed.cdx.json"
    & npm sbom --prefix $prefix --sbom-format=cyclonedx --include=dev --include=optional > $sbom
    if ($LASTEXITCODE -ne 0) { throw 'Installed npm inventory is incomplete.' }
    $data = Get-Content -LiteralPath $sbom -Raw | ConvertFrom-Json
    if ($data.bomFormat -cne 'CycloneDX' -or !@($data.components | Where-Object { $_.purl -like 'pkg:npm/*' }).Count) { throw 'Missing npm components.' }
    $audit = Join-Path $out "$app-advisories.json"
    & npm audit --prefix $prefix --include=dev --include=optional --registry=https://registry.npmjs.org --json > $audit
    $ex = $LASTEXITCODE
    $v = Get-Content -LiteralPath $audit -Raw | ConvertFrom-Json
    if ($null -eq $v.metadata.vulnerabilities.total -or $v.error) { throw 'npm audit coverage is unknown.' }
    if ($ex -ne 0 -or $v.metadata.vulnerabilities.total -ne 0) {
      $gate=$true
      # Public diagnosis only; retain the original raw report, exit and hard gate.
      if ($env:GITHUB_ACTIONS -eq 'true') {
        try { & python3 -B scripts/verification/npm_actual_audit_public_summary.py --scope $app --revision $Revision --raw-exit $ex }
        catch { Write-Host '{"schema":"campuseats-npm-actual-audit-public-summary-v1","projectionAvailable":false,"originalGateUnchanged":true}' }
      }
    }
  }
  # The original scanner writes every successful raw query/response and its complete findings.
  # Preserve its actual exit. Only candidate-specific, independently reviewed POM-only
  # observations can be classified; any new byte/range, gap, failure or actual match still blocks.
  & python3 scripts/verification/audit_maven_advisories.py $bom (Join-Path $out 'maven-advisories')
  $rawMavenExit=$LASTEXITCODE
  if ($rawMavenExit -notin @(0,1)) { $gate=$true }
  & python3 -B scripts/verification/maven_reviewed_gate.py --directory (Join-Path $out 'maven-advisories') --scope (Join-Path $out 'actual-maven-binary-scope.json') --spec scripts/verification/maven-descriptor-scope-r1.json --policy scripts/verification/maven-reviewed-material-r1.json --bom $bom --out (Join-Path $out 'maven-descriptor-applicability.json') --raw-exit $rawMavenExit --revision $Revision
  if ($LASTEXITCODE -ne 0) { $gate=$true }
  if ($gate) { throw 'One or more known-advisory checks reported findings or incomplete coverage.' }
} finally { Pop-Location }
