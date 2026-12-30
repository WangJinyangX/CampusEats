# Both complete saved images and the installed package database are inspected on their original, isolated runner.
# All full outputs remain private in runner temp. This workflow does not grant new transfer permission.
$ErrorActionPreference = 'Stop'
if ($env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or $env:GITHUB_JOB -cne 'ryuk-upstream' -or
    $env:GITHUB_REPOSITORY -cne 'WangJinyangX/CampusEats' -or $env:RUNNER_OS -cne 'Linux') {
  throw 'Not the dedicated upstream test job.'
}
$root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
. (Join-Path $root 'scripts/secure-files.ps1')
. (Join-Path $root 'scripts/lib/tool-download.ps1')
. (Join-Path $root 'scripts/lib/pinned-trivy.ps1')
$work = Join-Path $env:RUNNER_TEMP 'campuseats-ryuk-appliance'
$out = Join-Path $work 'actual-stage-scans'
if (!(Test-Path -LiteralPath $work -PathType Container) -or (Test-Path -LiteralPath $out)) { throw 'Fresh, verified stage outputs required.' }
[void][IO.Directory]::CreateDirectory($out)
$trivy = Get-PinnedProjectTrivy $root ''
$cache = Join-Path $env:RUNNER_TEMP 'campuseats-ryuk-trivy'
$lock = Get-Content -LiteralPath (Join-Path $root 'scripts/test-fixtures/ryuk/alpine-rootfs-lock.json') -Raw | ConvertFrom-Json
$want = @($lock.packages | ForEach-Object { "$($_.package)@$($_.version)" } | Sort-Object)
if ($want.Count -ne 16 -or @($want | Select-Object -Unique).Count -ne 16) { throw 'Incomplete package contract.' }
$unresolved = 0
. (Join-Path $PSScriptRoot 'ryuk-stage-scan-binding.ps1')
$baselineDB=$null
foreach ($role in @('final','build','installed-db')) {
  $report=Join-Path $out "$role.original.json"
  $cdx=Join-Path $out "$role.components.cdx.json"
  $log=Join-Path $out "$role.private.log"
  $argsCommon=@('--cache-dir',$cache,'--timeout','12m','--no-progress','--list-all-pkgs','--format','json','--output',$report)
  if ($role -cne 'final') {
    Assert-B2SameDB $baselineDB (Get-B2DBBinding $cache)
    $argsCommon += '--skip-db-update'
  }
  if ($role -ceq 'installed-db') {
    # Supplement the entire bootstrap image scan with a scan of its copied, real /rootfs package DB.
    # The full image scan, ELF/SONAME checks, and final runtime scan are not replaced by this witness.
    $witness=Join-Path $work 'actual-stage-db-witness'
    $dbfile=Join-Path $witness 'lib/apk/db/installed'
    $actual=(Get-Content -LiteralPath (Join-Path $work 'final-inventory.json') -Raw|ConvertFrom-Json)
    if ('sha256:'+(Get-FileHash -LiteralPath $dbfile -Algorithm SHA256).Hash.ToLowerInvariant() -cne $actual.installedDB) { throw 'Actual stage install database differs from the copied final identity.' }
    & $trivy rootfs @argsCommon --scanners vuln --pkg-types os $witness *> $log
  } else {
    $archive=Join-Path $work "$role-physical.tar"
    $source=(Get-Content -LiteralPath (Join-Path $work "$role-source.json") -Raw|ConvertFrom-Json)
    if ('sha256:'+(Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant() -cne $source.archive) { throw 'The actual scanned OCI/Docker bytes differ from the built output.' }
    & $trivy image @argsCommon --input $archive --scanners vuln,secret,license --pkg-types os,library *> $log
  }
  if ($LASTEXITCODE -ne 0) { throw 'Actual Trivy execution failed.' }
  $doc=Get-Content -LiteralPath $report -Raw|ConvertFrom-Json
  $db=Get-B2DBBinding $cache
  if ($null -eq $baselineDB) { $baselineDB=$db } else { Assert-B2SameDB $baselineDB $db }
  if ($doc.SchemaVersion -ne 2) { throw 'Missing full Trivy report.' }
  if ($role -cne 'installed-db') { Assert-B2ScanImage $doc.Metadata $source }
  $hits=0;$secrets=0;$pkgs=0
  foreach ($r in @($doc.Results)) {
    if ($r.Packages) { $pkgs+=@($r.Packages).Count }
    if ($r.Vulnerabilities) { $hits+=@($r.Vulnerabilities).Count }
    if ($r.Secrets) { $secrets+=@($r.Secrets).Count }
  }
  & $trivy convert --format cyclonedx --output $cdx $report *>> $log
  if ($LASTEXITCODE -ne 0) { throw 'Actual stage BOM generation failed.' }
  $bom=Get-Content -LiteralPath $cdx -Raw|ConvertFrom-Json
  if ($bom.bomFormat -cne 'CycloneDX') { throw 'Missing actual SBOM.' }
  if ($role -cne 'build') {
    $os=@($doc.Results|Where-Object {$_.Class -ceq 'os-pkgs' -and $_.Type -ceq 'alpine'})
    if ($doc.Metadata.OS.Family -cne 'alpine' -or $os.Count -ne 1) { throw 'Missing actual Alpine system inventory.' }
    $got=@($os[0].Packages|ForEach-Object {"$($_.Name)@$($_.Version)"}|Sort-Object)
    if ($got.Count -ne $want.Count -or @((Compare-Object -ReferenceObject $want -DifferenceObject $got -CaseSensitive)).Count) { throw 'Trivy did not represent the complete physical installation.' }
    $purls=@($bom.components|Where-Object {$_.purl -clike 'pkg:apk/alpine/*'}|ForEach-Object {"$($_.name)@$($_.version)"}|Sort-Object)
    if ($purls.Count -ne $want.Count -or @((Compare-Object -ReferenceObject $want -DifferenceObject $purls -CaseSensitive)).Count) { throw 'CycloneDX target does not cover every physical package.' }
  }
  $proof=[ordered]@{scope=$role;db=$db;report=(Get-B2ScanHash $report);cycloneDX=(Get-B2ScanHash $cdx)}
  if ($role -cne 'installed-db') { $proof.archive=$source.archive; $proof.config=$source.config; $proof.layers=@($source.diffIDs) }
  if ($role -ceq 'build') {
    $invpath=Join-Path $work 'build-inventory.json'
    $inv=Get-Content -LiteralPath $invpath -Raw | ConvertFrom-Json
    if ($inv.bootstrapELFs -ne 6 -or $inv.runtimePackages -ne $want.Count -or
        $inv.signedInputs -ne 18 -or @($inv.loadedBootstrapELFs).Count -ne 5 -or
        $inv.temporaryDevicesValidated -ne 5 -or
        $inv.installationHelperSHA256 -cne $lock.installationHelper.sha256) {
      throw 'The scratch bootstrap image must also bind its real loader, signed input files, temporary device proof and installed package database.'
    }
    $proof.physicalBootstrapInventory=Get-B2ScanHash $invpath
  }
  if ($role -ceq 'installed-db') { $proof.actualInstalledDB=Get-B2ScanHash $dbfile }
  $proof|ConvertTo-Json -Depth 8|Set-Content -LiteralPath (Join-Path $out "$role.binding.private.json") -Encoding utf8
  $unresolved += $hits+$secrets
  Write-Host "Alpine $role actual scan: packages=$pkgs, raw vulnerabilities=$hits, secret matches=$secrets."
}
if ($unresolved) { throw 'Unresolved actual Alpine stage findings; no fixture acceptance.' }
