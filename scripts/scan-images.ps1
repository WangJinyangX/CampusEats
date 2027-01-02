param(
  [Parameter(Mandatory)][string]$ServerImage, [Parameter(Mandatory)][string]$WebImage,
  [string]$MySqlImage = '', [string]$RedisImage = '',
  [string]$OutputDirectory = '.local/security', [string]$TrivyExecutable = '',
  [ValidateSet('Both', 'Server', 'Web')][string]$Service = 'Both'
)
$ErrorActionPreference = 'Stop'
$taskRoot = Split-Path $PSScriptRoot -Parent
. (Join-Path $PSScriptRoot 'secure-files.ps1')
. (Join-Path $PSScriptRoot 'lib/tool-download.ps1')
$outputRoot = [IO.Path]::GetFullPath($OutputDirectory, $taskRoot)
[void][IO.Directory]::CreateDirectory($outputRoot)
. (Join-Path $PSScriptRoot 'lib/pinned-trivy.ps1')
$version = '0.76.0'
$TrivyExecutable = Get-PinnedProjectTrivy $taskRoot $TrivyExecutable
$cache = Join-Path $taskRoot '.local/trivy-cache'
function Invoke-VulnerabilityScan([string]$Kind, [string]$Target, [string]$Report, [string]$Log, [switch]$MaintainedMysqlFull) {
  for ($attempt = 1; $attempt -le 2; $attempt++) {
    $repositories = if ($attempt -eq 1) {
      'ghcr.io/aquasecurity/trivy-db:2,mirror.gcr.io/aquasec/trivy-db:2'
    } else {
      'mirror.gcr.io/aquasec/trivy-db:2,ghcr.io/aquasecurity/trivy-db:2'
    }
    $packages = if ($Kind -eq 'image' -and $MaintainedMysqlFull) { 'os,library' } elseif ($Kind -eq 'image') { 'os' } else { 'library' }
    & $TrivyExecutable $Kind --cache-dir $cache --timeout 5m --no-progress --scanners vuln --pkg-types $packages --list-all-pkgs --db-repository $repositories --format json --output $Report $Target *>> $Log
    $code = $LASTEXITCODE
    if ($code -eq 0) { return 0 }
  }
  return $code
}

. (Join-Path $PSScriptRoot 'lib/vulnerability-gate.ps1')
. (Join-Path $PSScriptRoot 'lib/helper-fixture-public-scope.ps1')
. (Join-Path $PSScriptRoot 'lib/maintained-mysql-reviewed-scope.ps1')
. (Join-Path $PSScriptRoot 'lib/input-scan-public-diagnostic.ps1')
. (Join-Path $PSScriptRoot 'lib/input-role-exact-review.ps1')

function Export-ImageRuntimeBom([string]$ImageId, [string]$Log) {
  $containerId = $null
  $bom = Join-Path $outputRoot 'server-runtime-sbom.cdx.json'
  # Runtime JAR bytes are temporary hash-verification input, not a sealed
  # report. Linux ephemeral cleanup retains them until runner disposal.
  $jarScratch = Join-Path $taskRoot ('.local/build-inputs/runtime-jar-' + [guid]::NewGuid().ToString('N'))
  $jar = Join-Path $jarScratch 'app.jar'
  $manifest = Join-Path $outputRoot 'server-runtime-manifest.sha256'
  try {
    [void](New-SecureDirectory -Path $jarScratch)
    # create never starts a process. The exact resolved image ID and unique label bind all copies.
    $containerId = (& docker create --name ('campuseats-sbom-' + [guid]::NewGuid().ToString('N')) --label campuseats.purpose=sbom-extract --network none --entrypoint /bin/true $ImageId 2>> $Log) -join ''
    if ($LASTEXITCODE -ne 0 -or $containerId -notmatch '^[a-f0-9]{64}$') {
      throw 'Cannot create isolated SBOM extraction container.'
    }
    $actualImage = (& docker inspect --format '{{.Image}}' $containerId 2>> $Log) -join ''
    if ($LASTEXITCODE -ne 0 -or $actualImage -cne $ImageId) {
      throw 'Extraction container image differs from the requested image.'
    }
    foreach ($copy in @(@{source = '/app/sbom.cdx.json'; target = $bom }, @{source = '/app/app.jar'; target = $jar }, @{source = '/app/runtime-manifest.sha256'; target = $manifest })) {
      & docker cp ($containerId + ':' + $copy.source) $copy.target *>> $Log
      if ($LASTEXITCODE -ne 0) {
        throw 'The actual image is missing its runtime BOM, JAR or build manifest.'
      }
    }
    $hashes = @{}
    foreach ($line in @(Get-Content -LiteralPath $manifest)) {
      if ($line -notmatch '^([a-fA-F0-9]{64})\s+\*?(app\.jar|sbom\.cdx\.json)$') {
        throw 'Invalid runtime build manifest.'
      }
      $hashes[$Matches[2]] = $Matches[1]
    }
    if ($hashes.Count -ne 2 -or (Get-FileHash -LiteralPath $bom -Algorithm SHA256).Hash -ne $hashes['sbom.cdx.json'] -or (Get-FileHash -LiteralPath $jar -Algorithm SHA256).Hash -ne $hashes['app.jar']) {
      throw 'Runtime BOM/JAR hashes do not match the same-build manifest.'
    }
    $data = Get-Content -LiteralPath $bom -Raw | ConvertFrom-Json
    $maven = @($data.components | Where-Object { $_.purl -like 'pkg:maven/*' })
    # v1.0.0 images retain their original Maven artifact name when rescanned.
    if ($data.bomFormat -ne 'CycloneDX' -or $data.metadata.component.name -notin @('campuseats-server', 'sky-server') -or $maven.Count -lt 20) {
      throw 'Runtime BOM lacks the expected Maven application dependency inventory.'
    }
    [ordered]@{imageId = $ImageId; appJarSha256 = $hashes['app.jar']; sbomSha256 = $hashes['sbom.cdx.json']; mavenComponents = $maven.Count; source = 'BOM and JAR extracted from the same non-running image container' } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $outputRoot 'server-runtime-provenance.json') -Encoding utf8
    return $bom
  } finally {
    if (Test-Path -LiteralPath $jarScratch) { Move-ProjectFileToRecycleBin -Path $jarScratch }
    if ($containerId -match '^[a-f0-9]{64}$') {
      $label = (& docker inspect --format '{{index .Config.Labels "campuseats.purpose"}}' $containerId 2>> $Log) -join ''
      if ($LASTEXITCODE -eq 0 -and $label -ceq 'sbom-extract') {
        & docker rm $containerId *>> $Log
        if ($LASTEXITCODE -ne 0) { throw 'The owned SBOM extraction container could not be removed.' }
      } else { throw 'Cannot verify the owned SBOM extraction container for cleanup.' }
    }
  }
}

$failed = $false
$summary = [Collections.Generic.List[object]]::new()
$images = @(@{name = 'server'; image = $ServerImage }, @{name = 'web'; image = $WebImage })
if ($MySqlImage) { $images += @{name = 'mysql'; image = $MySqlImage } }
if ($RedisImage) { $images += @{name = 'redis'; image = $RedisImage } }
foreach ($item in $images) {
  if ($Service -ne 'Both' -and $item.name -ine $Service) { continue }
  $name = $item.name
  $maintainedMysqlScope=($name -ceq 'mysql' -and (Test-HostedMaintainedMysqlReviewScope $taskRoot))
  $log = Join-Path $outputRoot ($name + '-scan.log')
  $record = [ordered]@{service = $name; image = $item.image; imageId = $null; scannerVersion = $version; osScanExit = -1; osSbomExit = -1; osGateExit = -1; javaScanExit = $(if ($name -eq 'server') {
        -1
      } else {
        $null
      }); javaGateExit = $(if ($name -eq 'server') {
        -1
      } else {
        $null
      }); status = 'failed' }
  $osReport=$null;$javaReport=$null;$runtimeBom=$null
  if(Test-HostedMaintainedMysqlReviewScope $taskRoot){$record.sourceRevision=$env:GITHUB_SHA;$record.run=$env:GITHUB_RUN_ID;$record.attempt=$env:GITHUB_RUN_ATTEMPT}
  try {
    $imageId = (& docker image inspect --format '{{.Id}}' $item.image 2>> $log) -join ''
    if ($LASTEXITCODE -ne 0 -or $imageId -notmatch '^sha256:[a-f0-9]{64}$') {
      throw 'Cannot resolve the exact application image.'
    }
    $record.imageId = $imageId
    $osReport = Join-Path $outputRoot ($name + '-os-vulnerabilities.json')
    $record.osScanExit = Invoke-VulnerabilityScan -Kind 'image' -Target $imageId -Report $osReport -Log $log -MaintainedMysqlFull:$maintainedMysqlScope
    if ($record.osScanExit -eq 0) {
      & $TrivyExecutable convert --format cyclonedx --output (Join-Path $outputRoot ($name + '-os-sbom.cdx.json')) $osReport *>> $log
      $record.osSbomExit = $LASTEXITCODE
      $record.osGateExit = Test-VulnerabilityGate -Report $osReport -Gate (Join-Path $outputRoot ($name + '-os-gate.json')) -ExpectedClass 'os-pkgs'
      if($maintainedMysqlScope){
        $record.mysqlReviewedGateExit=1
        $proof=Get-SameTestedMaintainedMysqlFinalProof $taskRoot $imageId
        $data=Get-Content -LiteralPath $osReport -Raw|ConvertFrom-Json
        $review=Test-ExactMysqlVendorResidualReview $taskRoot $proof $data (Join-Path $outputRoot ($name+'-os-gate.json')) $record.osGateExit (Join-Path $outputRoot ($name+'-reviewed-vendor-residuals.json'))
        $record.mysqlReviewedGateExit=if($review.actualAccepted){0}else{1}
        $record.mysqlVendorResidualReview=[ordered]@{actualAccepted=$review.actualAccepted;originalGateExit=$record.osGateExit;rawCount=$review.rawCount;reviewedCount=$review.reviewedCount;unresolvedCount=$review.unresolvedCount;actualExpectedNotObserved=$review.actualExpectedNotObserved;notRawZero=$review.notRawZero;reason=$review.reason}
      }
    }
    # Java scanning is mandatory for server, even when the OS gate fails. A missing BOM is failure.
    if ($name -eq 'server') {
      $runtimeBom = Export-ImageRuntimeBom -ImageId $imageId -Log $log
      $javaReport = Join-Path $outputRoot 'server-java-vulnerabilities.json'
      $record.javaScanExit = Invoke-VulnerabilityScan -Kind 'sbom' -Target $runtimeBom -Report $javaReport -Log $log
      if ($record.javaScanExit -eq 0) {
        $record.javaGateExit = Test-VulnerabilityGate -Report $javaReport -Gate (Join-Path $outputRoot 'server-java-gate.json') -ExpectedClass 'lang-pkgs'
      }
    }
    $osAccepted=if($maintainedMysqlScope){$record.mysqlReviewedGateExit -eq 0}else{$record.osGateExit -eq 0}
    if ($record.osScanExit -eq 0 -and $record.osSbomExit -eq 0 -and $osAccepted -and ($name -ne 'server' -or ($record.javaScanExit -eq 0 -and $record.javaGateExit -eq 0))) {
      $record.status = 'passed'
    }
  } catch {
    'Image resolution, required SBOM extraction, report validation or scan failed; inspect local evidence.' | Add-Content -LiteralPath $log
  }
  if ($record.status -ne 'passed') {
    $failed = $true
    # Only project the already-written failed final scanner report's safe public
    # coordinates, never an arbitrary path, raw target, private JAR or exception.
    if(Test-HostedMaintainedMysqlReviewScope $taskRoot){
      foreach($scan in @(@{kind='image';path=$osReport;exit=$record.osScanExit;gate=$record.osGateExit},@{kind='sbom';path=$javaReport;exit=$record.javaScanExit;gate=$record.javaGateExit})){
        if($scan.exit -ne 0 -or !$scan.path -or !(Test-Path -LiteralPath $scan.path -PathType Leaf)){continue}
        try{
          $identity=@{config=$record.imageId}
          if($scan.kind -ceq 'sbom'){$identity.runtimeBomSha256=(Get-FileHash -LiteralPath $runtimeBom -Algorithm SHA256).Hash.ToLowerInvariant()}
          $failedData=Get-Content -LiteralPath $scan.path -Raw|ConvertFrom-Json
          Write-InputScanPublicDiagnostic 'Finals' $name $scan.kind $identity $failedData $record 'original-vulnerability-gate' $scan.gate
        }catch{Write-Host '{"schema":"campuseats-final-scan-safe-diagnostic-v1","projectionAvailable":false,"originalGateUnchanged":true}'}
      }
    }
  }
  $summary.Add($record)
}
$summary | ConvertTo-Json -Depth 7 | Set-Content -LiteralPath (Join-Path $outputRoot 'summary.json') -Encoding utf8
if ($failed) {
  throw 'Image security validation failed; full OS/Java findings and scanner status are retained in the output directory.'
}
# Do not turn diagnostic-only parent/stage continuation into a passing PR.
Assert-InputDiagnosticFinalClear $taskRoot
Write-Host 'Selected images passed required OS and Java runtime dependency gates; full findings and CycloneDX inventories were retained.'
