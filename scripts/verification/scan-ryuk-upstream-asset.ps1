# The original Go suite uses just one external image. Keep this diagnostic stage independent.
# All full originals and diagnostic streams stay in the private runner temp directory.
$ErrorActionPreference = 'Stop'
if ($env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or $env:GITHUB_JOB -cne 'ryuk-upstream' -or
    $env:GITHUB_REPOSITORY -cne 'WangJinyangX/CampusEats' -or $env:RUNNER_OS -cne 'Linux') {
  throw 'Not the dedicated upstream test job.'
}
$root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
. (Join-Path $root 'scripts/secure-files.ps1')
. (Join-Path $root 'scripts/lib/tool-download.ps1')
. (Join-Path $root 'scripts/lib/pinned-trivy.ps1')
$expected='sha256:846446f1570e732233d3026bfa80b922f2b2dee4a2bc9f0bf57825171ef9bd49'
$ref='docker.io/library/alpine@sha256:4982316723c1242097cdb63f1362899011d8f95168da8a619a774453b7d9e1c1'
$cache=Join-Path $env:RUNNER_TEMP 'campuseats-ryuk-trivy'
$out=Join-Path $env:RUNNER_TEMP 'campuseats-ryuk-upstream-private/alpine-scan'
if (!(Test-Path -LiteralPath (Split-Path $out -Parent)) -or (Test-Path -LiteralPath $out)) { throw 'Missing actual upstream stage or repeated scan.' }
[void][IO.Directory]::CreateDirectory($out)
$id=(& docker image inspect --format '{{.Id}}' $ref 2> (Join-Path $out 'inspect.stderr')) -join ''
if ($LASTEXITCODE -ne 0 -or $id -cne $expected) { throw 'The original test did not obtain this actual immutable input.' }
# Private verification witness only, never selected for the evidence envelope. No container starts here.
$publicWitness=Join-Path (Split-Path $out -Parent) 'alpine-public-reference.tar'
& docker image save --output $publicWitness $ref *> (Join-Path $out 'public-witness.log')
if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $publicWitness -PathType Leaf)) { throw 'Failed to bind the immutable public reference.' }
$trivy=Get-PinnedProjectTrivy $root ''
$report=Join-Path $out 'original.json'; $log=Join-Path $out 'private.log'
& $trivy image --image-src docker --cache-dir $cache --timeout 12m --no-progress --scanners vuln,secret,license --pkg-types os,library --list-all-pkgs --format json --output $report $id *> $log
if ($LASTEXITCODE -ne 0) { throw 'Upstream Alpine scan was incomplete.' }
$doc=Get-Content -LiteralPath $report -Raw|ConvertFrom-Json
$db=Get-Content -LiteralPath (Join-Path $cache 'db/metadata.json') -Raw|ConvertFrom-Json
$os=@($doc.Results|Where-Object {$_.Class -ceq 'os-pkgs' -and $_.Type -ceq 'alpine'})
if ($doc.SchemaVersion -ne 2 -or $doc.Metadata.ImageID -cne $id -or $doc.Metadata.OS.Family -cne 'alpine' -or !$db.UpdatedAt -or
    $os.Count -ne 1 -or !@($os[0].Packages|Where-Object {$_.Name -ceq 'alpine-baselayout' -and $_.Version}).Count -or
    !@($os[0].Packages|Where-Object {$_.Name -ceq 'busybox' -and $_.Version}).Count) {
  throw 'Incomplete actual Alpine OS package coverage.'
}
$hits=0;$secrets=0;$pkg=0
foreach ($r in $doc.Results) {
  if ($r.Packages) { $pkg+=@($r.Packages).Count }
  if ($r.Vulnerabilities) { $hits+=@($r.Vulnerabilities).Count }
  if ($r.Secrets) { $secrets+=@($r.Secrets).Count }
}
& $trivy convert --format cyclonedx --output (Join-Path $out 'components.cdx.json') $report *> (Join-Path $out 'cdx.log')
if ($LASTEXITCODE -ne 0) { throw 'Missing SBOM for the actual Alpine image.' }
$cdx=Get-Content -LiteralPath (Join-Path $out 'components.cdx.json') -Raw|ConvertFrom-Json
if ($cdx.bomFormat -cne 'CycloneDX' -or !@($cdx.components|Where-Object {$_.name -ceq 'busybox' -and $_.version}).Count) { throw 'SBOM misses the actual installed system inventory.' }
Write-Host "Upstream Alpine: actual packages=$pkg, raw vulnerability matches=$hits, secret matches=$secrets."
if ($hits -or $secrets) { throw 'Open actual input findings; preserve the failed gate.' }
