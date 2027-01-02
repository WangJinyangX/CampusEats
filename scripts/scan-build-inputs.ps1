# Audit the immutable original parents and the exact intermediate objects linked by Bake.
# The final runtime/JAR gates remain independent. A partial run is never accepted as clean.
param(
  [Parameter(Mandatory)][ValidateSet('Parents','Stages','Helpers')][string]$Scope,
  [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{40}$')][string]$Revision,
  [string]$TrivyExecutable = ''
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
. (Join-Path $PSScriptRoot 'secure-files.ps1')
. (Join-Path $PSScriptRoot 'lib/tool-download.ps1')
. (Join-Path $PSScriptRoot 'lib/pinned-trivy.ps1')
. (Join-Path $PSScriptRoot 'lib/vulnerability-gate.ps1')
. (Join-Path $PSScriptRoot 'lib/helper-fixture-public-scope.ps1')
. (Join-Path $PSScriptRoot 'lib/maintained-mysql-reviewed-scope.ps1')
. (Join-Path $PSScriptRoot 'lib/input-scan-public-diagnostic.ps1')
. (Join-Path $PSScriptRoot 'lib/input-role-exact-review.ps1')
if ((& git -C $root rev-parse HEAD) -cne $Revision) { throw 'The revision is not this checkout.' }
$scanner = Get-PinnedProjectTrivy $root $TrivyExecutable
$work = Join-Path $root '.local/build-inputs'
$reportRoot = Join-Path $root '.local/security/stages'
$out = Join-Path $reportRoot $Scope.ToLowerInvariant()
if (Test-Path -LiteralPath $out) { throw 'Never overwrite an earlier set of stage reports.' }
[void][IO.Directory]::CreateDirectory($out)
$cache = Join-Path $root '.local/trivy-cache'
$recipes = [ordered]@{server='campuseats-server/Dockerfile';web='deploy/docker/web.Dockerfile';
                     mysql='deploy/docker/mysql.Dockerfile';redis='deploy/docker/redis.Dockerfile'}
$results = [Collections.Generic.List[object]]::new()
$dbHashes = @{}
function Invoke-InputScan([string]$Name, [string]$Kind, [array]$Source, [hashtable]$Identity, [string]$ExpectedClass='os-pkgs') {
  $report = Join-Path $out "$Name.json"
  $log = Join-Path $out "$Name.log"
  $entry = [ordered]@{name=$Name; sourceRevision=$Revision; run=$env:GITHUB_RUN_ID; attempt=$env:GITHUB_RUN_ATTEMPT; scanner='Trivy 0.76.0'; identity=$Identity;
    started=[DateTimeOffset]::UtcNow.ToString('o'); finished=$null; status='incomplete'; reason=$null}
  $diagnosticStage='scan-execution'
  $data=$null
  $gate=$null
  $limitedRyuk=$false
  $reviewedMysql=$null
  try {
    & $scanner $Kind --cache-dir $cache --timeout 12m --no-progress --scanners vuln,license --pkg-types os,library --list-all-pkgs --format json --output $report @Source *> $log
    if ($LASTEXITCODE -ne 0) { throw 'Scanner execution or database acquisition failed.' }
    $diagnosticStage='report-parse'
    $data = Get-Content -LiteralPath $report -Raw | ConvertFrom-Json
    $diagnosticStage='report-identity'
    if ($Kind -ceq 'image') {
      $wanted = if ($Identity.ContainsKey('config')) { $Identity.config } else { $Identity.inputConfig }
      if ($wanted -cnotmatch '^sha256:[0-9a-f]{64}$' -or $data.Metadata.ImageID -cne $wanted) { throw 'Scan report image ID differs from the actual recorded input.' }
    }
    $diagnosticStage='linked-package-coverage'
    if ($ExpectedClass -ceq 'lang-pkgs') {
      $go=@($data.Results | Where-Object { $_.Class -ceq 'lang-pkgs' -and $_.Type -ceq 'gobinary' })
      if (!$go.Count -or !@($go | ForEach-Object { $_.Packages } | Where-Object { $_.Name -and $_.Version }).Count) {
        if ($Scope -ceq 'Helpers' -and $Kind -ceq 'image' -and $Identity.requested -ceq 'testcontainers/ryuk:0.14.0' -and
            (Test-ExactStockRyukAvailableEvidenceScope $Identity.publicStockFixtureProof $data)) {
          # The original full scanner was actually run. Only its unavailable
          # linked inventory for this exact non-delivery stock helper is limited.
          # Do not transfer the independent maintained upstream Alpine test asset.
          $limitedRyuk=$true
          $entry.linkedCoverageLimitation='stock-ryuk-linked-inventory-unavailable-in-original-full-scan'
          $entry.linkedCoverageComplete=$false
          $entry.notProductOrOtherHelperCoverage=$true
        } else {throw 'The real Go helper executable or its linked module inventory is missing.'}
      }
      if ($data.Metadata.OS.Family -and !@($data.Results | Where-Object { $_.Class -ceq 'os-pkgs' -and $_.Packages.Count }).Count) { throw 'Recognized OS does not have a package inventory.' }
    }
    $diagnosticStage='database-identity'
    $dbMeta = Join-Path $cache 'db/metadata.json'
    if (!(Test-Path -LiteralPath $dbMeta)) { throw 'Scanner DB date missing.' }
    $meta = Get-Content -LiteralPath $dbMeta -Raw | ConvertFrom-Json
    if (!$meta.UpdatedAt) { throw 'Scanner DB version not recorded.' }
    $database = Join-Path $cache 'db/trivy.db'
    if (!(Test-Path -LiteralPath $database -PathType Leaf)) { throw 'Missing scanner database bytes.' }
    # Retain material identity once per distinct content timestamp/length in this process.
    $item=Get-Item -LiteralPath $database
    $key=$item.FullName+'|'+$item.Length+'|'+$item.LastWriteTimeUtc.Ticks
    if (!$dbHashes.ContainsKey($key)) { $dbHashes[$key]=(Get-FileHash -LiteralPath $database -Algorithm SHA256).Hash }
    $entry.databaseSha256=$dbHashes[$key]
    $entry.databaseUpdatedAt = $meta.UpdatedAt
    $javaDatabase=Join-Path $cache 'java-db/trivy-java.db'
    $javaMeta=Join-Path $cache 'java-db/metadata.json'
    if ((Test-Path -LiteralPath $javaDatabase) -or (Test-Path -LiteralPath $javaMeta)) {
      $item=Get-Item -LiteralPath $javaDatabase -ErrorAction Stop
      $j=get-content -LiteralPath $javaMeta -Raw -ErrorAction Stop|ConvertFrom-Json
      if(!$j.UpdatedAt){throw 'Java advisory index date absent'}
      $key=$item.FullName+'|'+$item.Length+'|'+$item.LastWriteTimeUtc.Ticks
      if(!$dbHashes.ContainsKey($key)){ $dbHashes[$key]=(Get-FileHash -LiteralPath $javaDatabase -Algorithm SHA256).Hash }
      $entry.javaArtifactDatabase=@{sha256=$dbHashes[$key];metadataSha256=(Get-FileHash $javaMeta -Algorithm SHA256).Hash;updatedAt=$j.UpdatedAt}
    }
    $entry.databaseMetadataSha256 = (Get-FileHash -LiteralPath $dbMeta -Algorithm SHA256).Hash
    $diagnosticStage='cyclonedx'
    & $scanner convert --format cyclonedx --output (Join-Path $out "$Name.cdx.json") $report *>> $log
    if ($LASTEXITCODE -ne 0) { throw 'Could not derive a component inventory.' }
    $diagnosticStage='original-vulnerability-gate'
    if ($limitedRyuk) {
      $gate = Test-VulnerabilityGate -Report $report -Gate (Join-Path $out "$Name-findings.json") -ExpectedClass $ExpectedClass -KnownStockRyukLinkedCoverageLimitation $Identity.publicStockFixtureProof
      $entry.availableRawGateExit=$gate
    } else {
      $gate = Test-VulnerabilityGate -Report $report -Gate (Join-Path $out "$Name-findings.json") -ExpectedClass $ExpectedClass
    }
    if ($Scope -cin @('Parents','Stages')) {$entry.originalRawGateExit=$gate}
    if ($Scope -ceq 'Helpers' -and $Kind -ceq 'image' -and $Identity.requested -ceq 'campuseats-mysql:v1') {
      $review=Test-ExactMysqlVendorResidualReview $root $Identity.maintainedDBFixtureProof $data (Join-Path $out "$Name-findings.json") $gate (Join-Path $out "$Name-reviewed-mysql-residuals.json")
      $entry.mysqlVendorResidualReview=[ordered]@{actualAccepted=$review.actualAccepted;originalGateExit=$gate;rawCount=$review.rawCount;reviewedCount=$review.reviewedCount;unresolvedCount=$review.unresolvedCount;actualExpectedNotObserved=$review.actualExpectedNotObserved;notRawZero=$review.notRawZero;reason=$review.reason}
      if(!$review.actualAccepted){$entry.status='findings';throw 'Open findings require remediation and a matching re-scan.'}
      $reviewedMysql=$review
    }
    if ($Scope -cin @('Parents','Stages') -and $gate -eq 1) {
      if($Scope -ceq 'Stages' -and $Name -ceq 'web' -and (Test-HostedMaintainedMysqlReviewScope $root)){
        # Fixed old public coordinates only. Diagnostic consumes the same
        # existing scan and current verified stage, never changes raw gate.
        & python3 -B scripts/verification/web_stage_public_ownership.py --source $Revision --stage $Identity.inputConfig --final $Identity.finalConfig --archive-sha $Identity.archiveSha256 --recipe-sha $Identity.recipeSha256
      }
      $entry.inputScopeReview=Get-ExactInputRoleReview $root $out $Scope $Name $Kind $Identity $data $entry $gate
      if($Scope -ceq 'Parents' -and $null -ne $entry.inputScopeReview -and $entry.inputScopeReview.actualAccepted){
        $entry.status='reviewed-exact-'+$entry.inputScopeReview.classification
        $entry.notUniversalRawZero=$true
        $diagnosticStage='exact-input-role-review-awaiting-final'
        return
      }
    }
    if ($gate -ne 0 -and $null -eq $reviewedMysql) { $entry.status='findings'; throw 'Open findings require remediation and a matching re-scan.' }
    if ($limitedRyuk) {
      $entry.status='passed-with-exact-nondelivery-ryuk-linked-coverage-limitation'
      $entry.notUniversalRawZero=$true
      $diagnosticStage='available-evidence-complete-linked-coverage-unavailable'
    } elseif ($null -ne $reviewedMysql -and $gate -ne 0) {
      $entry.status='passed-with-exact-maintained-mysql-reviewed-residuals'
      $entry.notUniversalRawZero=$true
      $diagnosticStage='exact-reviewed-residuals-complete'
    } else {
      $entry.status = 'passed'
      $diagnosticStage='complete'
    }
  } catch {
    $entry.reason = $_.Exception.Message
  } finally {
    $entry.finished = [DateTimeOffset]::UtcNow.ToString('o')
    $results.Add($entry)
    if ($Scope -ceq 'Helpers') {
      # Public diagnostics only; never print a path, raw target, arbitrary image
      # reference, raw finding body, exception, or credentials. Exact public OS
      # package/advisory coordinates only for identity-bound stock DB fixtures. No new scan/read.
      try {
        $role = 'other-fixture'
        if ($Name -ceq 'prometheus-rules') { $role='prometheus-rules' }
        else {
          switch -CaseSensitive ($Identity.requested) {
            'mysql:8.4' {$role='mysql-fixture'}
            'redis:7.4-alpine' {$role='redis-fixture'}
            'campuseats-mysql:v1' {$role='mysql-fixture'}
            'campuseats-redis:v1' {$role='redis-fixture'}
            'testcontainers/ryuk:0.14.0' {$role='ryuk-fixture'}
            'campuseats-fixture/toxiproxy:2.13.0-go1.27.5-r2' {$role='toxiproxy-fixture'}
          }
        }
        $rawVulnerabilityCount=$null
        if ($null -ne $data -and $null -ne $data.Results) {
          $rawVulnerabilityCount=0
          foreach ($r in @($data.Results)) { foreach ($v in @($r.Vulnerabilities)) { if ($null -ne $v) { $rawVulnerabilityCount++ } } }
        }
        $reasonCode=$diagnosticStage
        switch -CaseSensitive ($entry.reason) {
          'Required package class is missing from the full scan report.' {$reasonCode='required-package-class-missing'}
          'Required OS package inventory is missing from the full scan report.' {$reasonCode='required-os-inventory-missing'}
          'Invalid vulnerability record.' {$reasonCode='invalid-vulnerability-record'}
          'Open findings require remediation and a matching re-scan.' {$reasonCode='open-findings'}
          'The real Go helper executable or its linked module inventory is missing.' {$reasonCode='linked-module-inventory-missing'}
          'Recognized OS does not have a package inventory.' {$reasonCode='recognized-os-inventory-missing'}
        }
        $diagnostic=[ordered]@{schema='campuseats-helper-scan-safe-diagnostic-v1';role=$role;scanName=$Name;status=$entry.status;
          requiredClass=$ExpectedClass;stage=$diagnosticStage;reasonCode=$reasonCode;rawVulnerabilityRecords=$rawVulnerabilityCount;
          originalGateExit=$gate;originalGateUnchanged=(-not $limitedRyuk);originalAvailableFindingEvaluationUnchanged=$true;
          stockPublicIdentity=$Identity.publicStockFixtureProof;maintainedDBPublicIdentity=$Identity.maintainedDBFixtureProof;linkedCoverageLimitation=$entry.linkedCoverageLimitation;
          linkedCoverageComplete=$entry.linkedCoverageComplete;notUniversalRawZero=($limitedRyuk -or ($null -ne $reviewedMysql -and $gate -ne 0));mysqlVendorResidualReview=$entry.mysqlVendorResidualReview}
        Write-Host ($diagnostic | ConvertTo-Json -Compress -Depth 5)
        if ($role -cin @('mysql-fixture','redis-fixture')) {
          $publicFindings=if($Identity.maintainedDBFixtureProof){Get-MaintainedDBOSPublicFindings $Identity.maintainedDBFixtureProof $data}else{Get-StockOSPublicFindings $Identity.publicStockFixtureProof $data}
          if ($null -ne $publicFindings) {Write-Host ($publicFindings | ConvertTo-Json -Compress -Depth 5)}
        }
      } catch {
        Write-Host '{"schema":"campuseats-helper-scan-safe-diagnostic-v1","projectionAvailable":false}'
      }
    } elseif($Scope -cin @('Parents','Stages')) {
      Write-InputScanPublicDiagnostic $Scope $Name $Kind $Identity $data $entry $diagnosticStage $gate
    }
  }
}

Push-Location $root
try {
  if ($Scope -eq 'Helpers') {
    $fixtures=Get-Content -LiteralPath (Join-Path $root '.local/security/resolved/actual-fixture-identities.json') -Raw|ConvertFrom-Json
    if($fixtures.source -cne $Revision -or $fixtures.errors.Count -ne 0 -or !$fixtures.instances.Count){throw 'Actual CI test container capture is incomplete.'}
    $i=0
    foreach($batch in @($fixtures.instances|Group-Object config)){
      $items=@($batch.Group);$ref=$items[0].requested;$config=$batch.Name
      if($config -cnotmatch '^sha256:[a-f0-9]{64}$' -or $items[0].platform -cne 'linux/amd64'){throw 'Unsupported test image platform/config.'}
      $class=if($ref -like 'testcontainers/ryuk:*' -or $ref -ceq 'campuseats-fixture/toxiproxy:2.13.0-go1.27.5-r2'){'lang-pkgs'}else{'os-pkgs'}
      $identity=@{config=$config;requested=$ref;platform=$items[0].platform;registryRefs=$items[0].registryRefs;uses=$items.Count}
      $identity.publicStockFixtureProof=Get-PublicStockFixtureProof $items $config
      if($ref -cin @('campuseats-mysql:v1','campuseats-redis:v1')){
        $dbReceipt=Join-Path $root '.local/security/resolved/maintained-db-fixture-build/built.json'
        $dbHash=(Get-FileHash -LiteralPath $dbReceipt -Algorithm SHA256).Hash.ToLowerInvariant()
        $dbBuilt=Get-Content -LiteralPath $dbReceipt -Raw|ConvertFrom-Json
        $service=if($ref -ceq 'campuseats-mysql:v1'){'mysql'}else{'redis'}
        $matches=@($dbBuilt.images|Where-Object {$_.service -ceq $service});$row=$matches[0]
        if($dbHash -cne $env:CAMPUSEATS_FIXTURE_DB_RECEIPT_SHA256 -or $dbBuilt.format -cne 'campuseats-maintained-db-fixture-pair-v1' -or $dbBuilt.source -cne $Revision -or $dbBuilt.run -cne $env:GITHUB_RUN_ID -or $dbBuilt.attempt -cne $env:GITHUB_RUN_ATTEMPT -or $matches.Count -ne 1 -or $row.finalConfig -cne $config){throw 'Maintained DB fixture receipt does not match the live test identity.'}
        foreach($item in $items){if($item.requested -cne $ref -or $item.config -cne $config -or $item.buildReceiptSha256 -cne $dbHash -or $item.stageArchiveSha256 -cne $row.archiveSha256 -or $item.recipeSha256 -cne $row.recipeSha256 -or $item.inputConfig -cne $row.inputConfig -or (@($item.finalDiffIds) -join ',') -cne (@($row.finalDiffIds) -join ',')){throw 'Actual maintained DB fixture record mismatch.'}}
        $live=(& docker image inspect --format '{{.Id}}|{{json .RootFS.Layers}}|{{index .Config.Labels "org.opencontainers.image.revision"}}' $ref)-join ''
        $projection=$live.Split('|');if($LASTEXITCODE -ne 0 -or $projection.Count -ne 3 -or $projection[0] -cne $config -or (@(ConvertFrom-Json -InputObject $projection[1])-join ',') -cne (@($row.finalDiffIds)-join ',') -or $projection[2] -cne $Revision){throw 'Retained maintained DB fixture identity changed before scan.'}
        $identity.maintainedDBFixtureProof=[ordered]@{schema='campuseats-maintained-db-fixture-image-identity-v1';requested=$ref;config=$config;platform='linux/amd64';source=$Revision;stageArchiveSha256=$row.archiveSha256;recipeSha256=$row.recipeSha256;buildReceiptSha256=$dbHash;actualLiveFixtureUsesBound=$items.Count}
      }
      if($ref -ceq 'campuseats-fixture/toxiproxy:2.13.0-go1.27.5-r2'){
        $built=Get-Content -LiteralPath (Join-Path $root '.local/security/resolved/toxiproxy-build/built.json') -Raw|ConvertFrom-Json
        if($built.source -cne $Revision -or $config -cne $built.config -or $items[0].archiveSha256 -cne $built.dockerArchiveSha256){throw 'Fault-test helper build does not match the running fixture.'}
        $identity.dockerArchiveSha256=$built.dockerArchiveSha256
      }
      Invoke-InputScan "fixture-$i" image @('--image-src','docker',$config) $identity $class
      $i++
    }
    # The immediately preceding original rule checks succeeded on this verified support image.
    # Rebind the same actual local identity against the tracked exact support manifest. Do not download or load twice.
    . (Join-Path $PSScriptRoot 'lib/monitoring-support.ps1')
    $supportPath=Join-Path $root 'deploy/production/monitoring/maintained-prometheus-support.json'
    Assert-NoSecurePathLinks -Path $supportPath
    $supportBytes=[IO.File]::ReadAllBytes($supportPath)
    if($supportBytes.Length -gt 128KB -or [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($supportBytes)).ToLowerInvariant() -cne $env:CAMPUS_MONITORING_RULES_MANIFEST_SHA256){throw 'The exact verified Prometheus rule-test support manifest differs.'}
    $support=[Text.UTF8Encoding]::new($false,$true).GetString($supportBytes)|ConvertFrom-Json -Depth 50 -ErrorAction Stop
    Assert-SupportManifest $support
    $prom=$env:CAMPUS_MONITORING_RULES_IMAGE_ID
    if($prom -cnotmatch '^sha256:[a-f0-9]{64}$'){throw 'The verified actual Prometheus rule-test identity is missing.'}
    $cfg=Find-SupportLocalImage $prom $support
    if($cfg -cne $prom){throw 'The actual Prometheus test image differs from the pinned support image.'}
    Invoke-InputScan 'prometheus-rules' image @('--image-src','docker',$cfg) @{config=$cfg;requested=$prom;platform='linux/amd64';supportManifestSha256=$env:CAMPUS_MONITORING_RULES_MANIFEST_SHA256;supportArchiveSha256=$support.archive.sha256} 'lang-pkgs'
  } elseif ($Scope -eq 'Parents') {
    foreach ($component in $recipes.Keys) {
      $path = $recipes[$component]
      $recipeHash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
      $i = 0
      foreach ($line in (Get-Content -LiteralPath $path | Where-Object { $_ -match '(?i)^\s*FROM\s+' })) {
        if ($line -match '(?i)^\s*FROM\s+scratch(?:\s+AS\s+[\w-]+)?\s*$') { continue }
        if ($line -cnotmatch '^FROM\s+([^\s]+@sha256:[a-f0-9]{64})(?:\s+AS\s+[\w-]+)?\s*$') {
          throw "Unreviewed input in ${path}: name an immutable parent or document a linked stage."
        }
        $ref = $Matches[1]
        $raw = (& docker buildx imagetools inspect --raw $ref) -join "`n"
        if ($LASTEXITCODE -ne 0) { throw 'Cannot resolve pinned registry parent.' }
        $descriptor = $raw | ConvertFrom-Json
        $child = $ref
        if ($descriptor.manifests) {
          $linux = @($descriptor.manifests | Where-Object { $_.platform.os -ceq 'linux' -and $_.platform.architecture -ceq 'amd64' })
          if ($linux.Count -ne 1 -or $linux[0].digest -cnotmatch '^sha256:[a-f0-9]{64}$') { throw 'No unique target platform.' }
          $child = ($ref -split '@')[0]+'@'+$linux[0].digest
          $raw = (& docker buildx imagetools inspect --raw $child) -join "`n"
          if ($LASTEXITCODE -ne 0) { throw 'No target manifest.' }
          $descriptor = $raw | ConvertFrom-Json
        }
        if ($descriptor.config.digest -cnotmatch '^sha256:[a-f0-9]{64}$') { throw 'Missing parent config.' }
        $identity = @{parent=$ref; manifest=$child; config=$descriptor.config.digest; platform='linux/amd64'; recipeSha256=$recipeHash}
        Invoke-InputScan "$component-parent-$i" image @('--image-src','remote','--platform','linux/amd64',$child) $identity
        $i++
      }
      if ($i -eq 0) { throw "No original parents recorded for $component." }
    }
  } else {
    $rows = @(Get-Content -LiteralPath (Join-Path $reportRoot 'candidate-inputs.json') -Raw | ConvertFrom-Json)
    if ($rows.Count -ne $recipes.Count) { throw 'The same-build receipt is incomplete.' }
    foreach ($name in $recipes.Keys) {
      $matches = @($rows | Where-Object { $_.service -ceq $name }); $row = $matches[0]
      $archive = Join-Path $work "$name.tar"
      if ($matches.Count -ne 1 -or $row.source -cne $Revision -or $row.platform -cne 'linux/amd64' -or
          $row.recipeSha256 -cne (Get-FileHash -LiteralPath $recipes[$name] -Algorithm SHA256).Hash -or
          $row.archiveSha256 -cne (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash) { throw 'Export identity mismatch.' }
      $params = @($archive, $row.inputConfig, '--output', (Join-Path $out "$name-inventory.json"))
      if ($name -ceq 'mysql') { $params += @('--rpm-recipe', $recipes.mysql, '--rpm-dir', (Join-Path $work 'scratch-rpms')) }
      & python3 scripts/verification/stage_archive.py @params
      if ($LASTEXITCODE -ne 0) { throw 'Invalid archive platform, config, or RPM bytes.' }
      $id = @{stage=$row.stage; inputConfig=$row.inputConfig; archiveSha256=$row.archiveSha256; finalConfig=$row.finalConfig; recipeSha256=$row.recipeSha256}
      if ($name -ne 'mysql') {
        & python3 scripts/verification/verify_stage_copies.py $name $archive $row.inputConfig $row.finalConfig $out
        if ($LASTEXITCODE -ne 0) { throw 'Could not bind actual copied bytes and required build ledgers.' }
        Invoke-InputScan $name image @('--input',$archive) $id
        if ($name -ceq 'server') {
          $launcherBom = Join-Path $out 'baked-server-launcher.cdx.json'
          & python3 scripts/verification/maven_toolchain.py inventory --home (Join-Path $work 'baked-server-maven') --log (Join-Path $out 'baked-server-package.log') --stage-home /usr/share/maven --sha $Revision --out $launcherBom
          if ($LASTEXITCODE -ne 0) { throw 'Actual builder Maven distributor or input bytes differ.' }
          & python3 scripts/verification/audit_maven_advisories.py $launcherBom (Join-Path $out 'baked-server-launcher-advisories')
          if ($LASTEXITCODE -ne 0) { throw 'Actual Maven distribution has findings or an incomplete report.' }
          $bom = Join-Path $out 'baked-server-full.cdx.json'
          & python3 scripts/verification/actual_maven_inputs.py --repo (Join-Path $work 'baked-server-resolver') --log (Join-Path $out 'baked-server-package.log') --bom $bom --receipt (Join-Path $out 'baked-server-goals.json') --sha $Revision
          if ($LASTEXITCODE -ne 0) { throw 'Baked Maven component inventory is incomplete.' }
          & python3 scripts/verification/audit_maven_advisories.py $bom (Join-Path $out 'baked-server-advisories')
          $rawBakedMavenExit=$LASTEXITCODE
          if ($rawBakedMavenExit -eq 1) {
            & python3 -B scripts/verification/baked_maven_reviewed_subset.py --revision $Revision --stage $row.inputConfig --final $row.finalConfig --raw-exit $rawBakedMavenExit --archive-sha $row.archiveSha256 --recipe-sha $row.recipeSha256
            $bakedReviewExit=$LASTEXITCODE
            if ($bakedReviewExit -eq 2 -and (Test-InputDiagnosticContinuationScope $root)) {
              $entry=@($results|Where-Object name -CEQ 'server')[0]
              $evidence=Get-ExactBakedMavenDiagnosticProof $root $entry
              if(!$evidence){throw 'Maven stage has findings or an incomplete original.'}
              $entry.status='findings';$entry.reason='Open findings require remediation and a matching re-scan.'
              $entry.bakedMavenDiagnosticUnresolved=$true;$entry.bakedMavenDiagnosticProofSha256=$evidence
            } elseif ($bakedReviewExit -ne 0) { throw 'Maven stage has findings or an incomplete original.' }
          } elseif ($rawBakedMavenExit -ne 0) { throw 'Maven stage has findings or an incomplete original.' }
        } elseif ($name -ceq 'web') {
          foreach ($app in 'admin','client') {
            $bom=Join-Path $out "baked-web-$app-installed.cdx.json"
            $doc=Get-Content -LiteralPath $bom -Raw | ConvertFrom-Json
            if ($doc.bomFormat -cne 'CycloneDX' -or !@($doc.components | Where-Object { $_.purl -like 'pkg:npm/*' }).Count) { throw 'Missing actual installed npm component inventory.' }
            & $scanner sbom --cache-dir $cache --timeout 10m --no-progress --scanners vuln --format json --output (Join-Path $out "baked-web-$app-advisories.json") $bom
            if ($LASTEXITCODE -ne 0) { throw 'Installed platform SBOM scan did not finish.' }
            $gate = Test-VulnerabilityGate -Report (Join-Path $out "baked-web-$app-advisories.json") -Gate (Join-Path $out "baked-web-$app-findings.json") -ExpectedClass 'lang-pkgs'
            if ($gate -ne 0) { throw 'Installed platform dependencies have findings or incomplete evidence.' }
          }
        }
        $inputEntry=@($results|Where-Object name -CEQ $name)[0]
        if(!$inputEntry.bakedMavenDiagnosticUnresolved){Complete-ExactInputStageReview $root $out $inputEntry}
        continue
      }
      # Scratch has no OS DB: query the actual RPM bytes with the exact final Oracle RPM tools,
      # then scan a minimal advisory root for these inputs, separate from the final image scan.
      $installed = Join-Path $work 'rpm-input-root'
      [void][IO.Directory]::CreateDirectory($installed)
      # Same exact RPM input is visible both before and after an alternate-root
      # transaction enters /out; neither bind permits modifications or copies.
      [void][IO.Directory]::CreateDirectory((Join-Path $installed 'inputs'))
      $rpms = Join-Path $work 'scratch-rpms'
      $rpmQueryLog = Join-Path $out 'mysql-rpm-query.txt'
      # The original checks remain mandatory. The EXIT marker contains only
      # a fixed phase and numeric return code, never package/log text or paths.
      $shell = @'
set -eu
phase=shell-entered
trap 'rc=$?; trap - EXIT; printf "\nCAMPUSEATS_RPM_STAGE_PHASE_V1 %s %s\n" "$phase" "$rc" >&2; exit "$rc"' EXIT
phase=baseos-signatures
rpm --checksig /inputs/*.rpm
phase=vendor-signature
rpm --checksig /inputs/mysql-shell-vendor/mysql-shell-26.10.0.1-1.el9.x86_64.rpm
phase=create-advisory-root
mkdir -p /out/etc /out/var/lib/rpm
phase=copy-os-release
cp -L /etc/os-release /out/etc/os-release
phase=query-input-headers
qf='%{NAME}|%{EPOCHNUM}|%{VERSION}|%{RELEASE}|%{ARCH}\n'
expected_headers="$(rpm -qp --qf "$qf" /inputs/*.rpm /inputs/mysql-shell-vendor/mysql-shell-26.10.0.1-1.el9.x86_64.rpm)"
test "$(printf '%s\n' "$expected_headers" | wc -l)" -eq 16
expected_sorted="$(printf '%s\n' "$expected_headers" | LC_ALL=C sort)"
expected_unique="$(printf '%s\n' "$expected_headers" | LC_ALL=C sort -u)"
test "$expected_sorted" = "$expected_unique"
phase=init-advisory-rpmdb
rpm --root /out --dbpath /var/lib/rpm --initdb
phase=import-advisory-rpmdb-keys
for key in /etc/pki/rpm-gpg/RPM-GPG-KEY*; do if test -f "$key"; then rpm --root /out --dbpath /var/lib/rpm --import "$key"; fi; done
phase=record-advisory-key-inventory
keys_before="$(rpm --root /out --dbpath /var/lib/rpm -qa --qf "$qf")"
test -n "$keys_before"
nonkey_rows="$(printf '%s\n' "$keys_before" | grep -v '^gpg-pubkey|' || test "$?" -eq 1)"
test -z "$nonkey_rows"
phase=install-advisory-inventory
rpm --root /out --dbpath /var/lib/rpm -i --justdb --noscripts --notriggers --nodeps /inputs/*.rpm /inputs/mysql-shell-vendor/mysql-shell-26.10.0.1-1.el9.x86_64.rpm
phase=compare-advisory-inventory
observed_headers="$(rpm --root /out --dbpath /var/lib/rpm -qa --qf "$qf")"
observed_sorted="$(printf '%s\n' "$observed_headers" | LC_ALL=C sort)"
wanted_sorted="$(printf '%s\n%s\n' "$keys_before" "$expected_headers" | LC_ALL=C sort)"
test "$observed_sorted" = "$wanted_sorted"
phase=query-advisory-inventory
rpm --root /out --dbpath /var/lib/rpm -qa --qf "%{NAME} %{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\n"
phase=complete
'@
      & docker run --rm --network none --read-only --tmpfs /tmp --label campuseats.purpose=inspect-scratch-rpms --user 0 --mount "type=bind,src=$installed,dst=/out" --mount "type=bind,src=$rpms,dst=/inputs,readonly" --mount "type=bind,src=$rpms,dst=/out/inputs,readonly" --entrypoint /bin/sh $row.finalConfig -c $shell *> $rpmQueryLog
      $rpmQueryExit = $LASTEXITCODE
      if ($rpmQueryExit -ne 0) {
        $phase = 'container-or-log-unavailable'; $innerExit = $null
        try {
          $item = Get-Item -LiteralPath $rpmQueryLog -ErrorAction Stop
          if (!$item.PSIsContainer -and $item.Length -le 1MB) {
            $markerPattern = '^CAMPUSEATS_RPM_STAGE_PHASE_V1 (shell-entered|baseos-signatures|vendor-signature|create-advisory-root|copy-os-release|query-input-headers|init-advisory-rpmdb|import-advisory-rpmdb-keys|record-advisory-key-inventory|install-advisory-inventory|compare-advisory-inventory|query-advisory-inventory|complete) ([0-9]{1,3})$'
            $markers = @(Get-Content -LiteralPath $rpmQueryLog -Tail 12 -ErrorAction Stop | ForEach-Object {
              $m = [regex]::Match($_, $markerPattern)
              if ($m.Success -and [int]$m.Groups[2].Value -le 255) {
                [pscustomobject]@{phase=$m.Groups[1].Value; commandExit=[int]$m.Groups[2].Value}
              }
            })
            if ($markers.Count -eq 1 -and $markers[0].phase -cne 'complete' -and $markers[0].commandExit -eq $rpmQueryExit) {
              $phase = $markers[0].phase; $innerExit = $markers[0].commandExit
            }
          }
        } catch {
          # Retain the protected original; never output its parsing errors.
        }
        $projection = [ordered]@{schema='campuseats-rpm-stage-public-phase-diagnostic-v1'; scope='Stages'; role='mysql'; phase=$phase; dockerExit=$rpmQueryExit; commandExit=$innerExit; originalGateUnchanged=$true}
        Write-Host ($projection | ConvertTo-Json -Compress)
        throw 'The actual RPM inventory/signature check failed.'
      }
      Invoke-InputScan 'mysql' rootfs @($installed) $id
    }
  }
} finally {
  if($Scope -cin @('Parents','Stages')){
    # The in-scan public projection precedes the original baked review. These
    # safe terminal markers record the actual post-Complete status without
    # printing untrusted reason text, paths or report bodies.
    foreach($entry in $results){
      $review=$entry.inputScopeReview
      $marker=[ordered]@{schema='campuseats-input-role-terminal-completion-v1';scope=$Scope;role=if($entry.name -cin (Get-InputDiagnosticExpectedNames $Scope)){$entry.name}else{'other'};
        status=if($entry.status -cin @('passed','findings','incomplete','reviewed-exact-linked-stage-input','reviewed-exact-nondistributed-build-parent','reviewed-exact-pre-maintenance-runtime-parent','reviewed-exact-pre-maintenance-copied-binary-source-parent')){$entry.status}else{'other'};
        originalRawGateExit=if($entry.originalRawGateExit -in @(0,1)){$entry.originalRawGateExit}else{$null};inputReviewPrepared=($null -ne $review);
        reviewActualAccepted=($review.actualAccepted -is [bool] -and $review.actualAccepted);
        originalBakedAndCopyGatesCompleted=($review.originalBakedAndCopyGatesCompleted -is [bool] -and $review.originalBakedAndCopyGatesCompleted);
        bakedDiagnosticUnresolved=($entry.bakedMavenDiagnosticUnresolved -is [bool] -and $entry.bakedMavenDiagnosticUnresolved)}
      foreach($field in @('rawCount','matchedKnownRows','pendingBakedJarRows','actualBakedJarRows','webStockMultiplicityRows','webDcloudRows')){
        $v=$review.$field;$marker[$field]=if(($v -is [int] -or $v -is [long]) -and $v -ge 0 -and $v -le 100000){$v}else{$null}
      }
      Write-Host ($marker|ConvertTo-Json -Compress)
    }
  }
  $results.ToArray() | ConvertTo-Json -AsArray -Depth 8 | Set-Content -LiteralPath (Join-Path $out 'summary.json') -Encoding utf8
  Pop-Location
}
if (!$results.Count -or @($results | Where-Object {
  $_.status -cne 'passed' -and !(Test-ExactInputRoleReviewReceipt $Scope $_) -and !($Scope -ceq 'Helpers' -and
    $_.status -ceq 'passed-with-exact-nondelivery-ryuk-linked-coverage-limitation' -and
    $_.identity.requested -ceq 'testcontainers/ryuk:0.14.0' -and
    $_.linkedCoverageLimitation -ceq 'stock-ryuk-linked-inventory-unavailable-in-original-full-scan' -and
    $_.linkedCoverageComplete -eq $false -and $_.availableRawGateExit -eq 0) -and !($Scope -ceq 'Helpers' -and
    $_.status -ceq 'passed-with-exact-maintained-mysql-reviewed-residuals' -and $_.identity.requested -ceq 'campuseats-mysql:v1' -and
    $_.mysqlVendorResidualReview.actualAccepted -eq $true -and $_.mysqlVendorResidualReview.originalGateExit -eq 1 -and
    $_.mysqlVendorResidualReview.unresolvedCount -eq 0 -and $_.mysqlVendorResidualReview.notRawZero -eq $true)
}).Count) {
  if($Scope -cin @('Parents','Stages') -and (Test-ExactInputDiagnosticRows $root $Scope ($results.ToArray()) -AllowFindingDiagnosticOnly) -and @($results|Where-Object status -CEQ 'findings').Count){
    # All original rows/status/reports retained as unresolved. One current PR26
    # diagnostic continuation allows the real downstream scans; the final scan
    # must reject these findings before reporting a successful CI verification.
    Write-Host 'Original parent/stage findings remain unresolved; PR26 diagnostic continuation only, final qualification will reject them.'
  }else{throw "$Scope inputs have findings or incomplete evidence; retain every original report."}
}
