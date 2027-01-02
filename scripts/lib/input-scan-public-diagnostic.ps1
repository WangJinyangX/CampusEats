# Diagnostic only: project safe public upstream coordinates from the already
# parsed original report. No raw target/path/exception, scanner change or waiver.
function Get-InputScanPublicIdentity([string]$Scope,[string]$Name,[string]$Kind,$Identity) {
  $sha='^sha256:[a-f0-9]{64}$';$hex='^[a-fA-F0-9]{64}$'
  if ($Scope -ceq 'Parents' -and $Kind -ceq 'image') {
    # Exact checked-in public upstream references for the original seven roles.
    $parents=@{
      'server-parent-0'='maven:3.10.3-eclipse-temurin-21@sha256:f730a52ec8fe6a7d1de467e7e06f5dc002691ef6c631ef6b7fb166f56b6e1ba2';
      'server-parent-1'='eclipse-temurin:21.0.13.1_2-jre-alpine-3.24@sha256:5d7689f47d670aca766b9503a70bccc2d73b4eb9221ae8f714ae958313c4ce70';
      'web-parent-0'='node:24.24.0-bookworm-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202';
      'web-parent-1'='nginx:1.30.9-alpine3.24-slim@sha256:42e4bf30f03dc544d9e7d5e3c09bb8eb7dea1e72f6892c9f828474c8d8e2ec84';
      'mysql-parent-0'='mysql:8.4.13.1@sha256:32e5836cf9530d670b55a27114f647c7d6bca27efacb87b47f83b41e7362c378';
      'redis-parent-0'='redis:7.4.12-alpine@sha256:ec1c2d3603c3d7d65b153bedda0248b641aa3bd7684503406b27b9e870ac0796';
      'redis-parent-1'='alpine:3.24.4@sha256:0f49f331d9212aff11b932863be4eb01cdf962969aa86dab7d1ee21ac6f5f52b'}
    if(!$parents.ContainsKey($Name) -or $Identity.parent -cne $parents[$Name] -or $Identity.config -cnotmatch $sha -or $Identity.platform -cne 'linux/amd64' -or $Identity.recipeSha256 -cnotmatch $hex){return $null}
    $parts=([string]$Identity.manifest).Split('@');$repo=($parents[$Name].Split('@'))[0]
    if($parts.Count -ne 2 -or $parts[0] -cne $repo -or $parts[1] -cnotmatch $sha){return $null}
    return [ordered]@{role=$Name;kind='image';parent=$parents[$Name];selectedManifest=$parts[1];config=$Identity.config;platform='linux/amd64';recipeSha256=$Identity.recipeSha256}
  }
  if ($Scope -ceq 'Stages') {
    $aliases=@{server='build';web='build';mysql='runtime-rpms';redis='upstream'}
    if(!$aliases.ContainsKey($Name) -or $Identity.stage -cne $aliases[$Name] -or $Identity.inputConfig -cnotmatch $sha -or $Identity.finalConfig -cnotmatch $sha -or $Identity.archiveSha256 -cnotmatch $hex -or $Identity.recipeSha256 -cnotmatch $hex -or ($Name -ceq 'mysql' -and $Kind -cne 'rootfs') -or ($Name -cne 'mysql' -and $Kind -cne 'image')){return $null}
    return [ordered]@{role=$Name;kind=$Kind;linkedStage=$Identity.stage;inputConfig=$Identity.inputConfig;finalConfig=$Identity.finalConfig;stageArchiveSha256=$Identity.archiveSha256;recipeSha256=$Identity.recipeSha256;platform='linux/amd64'}
  }
  if($Scope -ceq 'Finals' -and $Name -cin @('server','web','mysql','redis') -and $Identity.config -cmatch $sha -and ($Kind -ceq 'image' -or ($Kind -ceq 'sbom' -and $Name -ceq 'server' -and $Identity.runtimeBomSha256 -cmatch $hex))){
    return [ordered]@{role=$Name;kind=$Kind;config=$Identity.config;platform='linux/amd64';runtimeBomSha256=$Identity.runtimeBomSha256}
  }
  return $null
}
function Get-InputScanPublicDiagnostic([string]$Scope,[string]$Name,[string]$Kind,$Identity,$Data,$Entry,[string]$Stage,$Gate) {
  $safeIdentity=Get-InputScanPublicIdentity $Scope $Name $Kind $Identity
  $knownStage=@('scan-execution','report-parse','report-identity','linked-package-coverage','database-identity','cyclonedx','original-vulnerability-gate','complete','exact-input-role-review-awaiting-final')
  $reason=if($Stage -cin $knownStage){$Stage}else{'other'}
  switch -CaseSensitive ($Entry.reason) {
    'Required package class is missing from the full scan report.' {$reason='required-package-class-missing'}
    'Required OS package inventory is missing from the full scan report.' {$reason='required-os-inventory-missing'}
    'Invalid vulnerability record.' {$reason='invalid-vulnerability-record'}
    'Open findings require remediation and a matching re-scan.' {$reason='open-findings'}
    'Scan report image ID differs from the actual recorded input.' {$reason='report-image-identity-mismatch'}
    'Scanner execution or database acquisition failed.' {$reason='scanner-execution-or-db-failed'}
    'Could not derive a component inventory.' {$reason='cyclonedx-conversion-failed'}
  }
  $summary=[ordered]@{schema='campuseats-parent-stage-public-scan-diagnostic-v1';scope=$Scope;role=if($Name -cmatch '^(?:server|web|mysql|redis)(?:-parent-[0-9]{1,2})?$'){$Name}else{'other'};identity=$safeIdentity;
    status=if($Entry.status -cin @('passed','findings','incomplete','failed','reviewed-exact-nondistributed-build-parent','reviewed-exact-pre-maintenance-runtime-parent','reviewed-exact-pre-maintenance-copied-binary-source-parent','reviewed-exact-linked-stage-input')){$Entry.status}else{'other'};reasonCode=$reason;originalGateExit=if($null -ne $Gate -and $Gate -in @(0,1)){$Gate}else{$null};originalGateUnchanged=$true;notRiskAcceptance=$true;
    projectionAvailable=$false;rawVulnerabilityRecords=$null;projectedRecords=0;omittedRecords=$null;withheldCoordinateRows=$null;reportIdentityBinding='unavailable';supplementalExpatCount=$null}
  $rows=@();$supplemental=@()
  if($null -eq $Data -or $null -eq $Data.Results -or $null -eq $safeIdentity){return [ordered]@{summary=$summary;rows=$rows;supplemental=$supplemental}}
  if($Kind -ceq 'image'){
    $wanted=if($Scope -cin @('Parents','Finals')){$safeIdentity.config}else{$safeIdentity.inputConfig}
    if($Data.Metadata.ImageID -cne $wanted){$summary.reportIdentityBinding='mismatch';return [ordered]@{summary=$summary;rows=$rows;supplemental=$supplemental}}
    $summary.reportIdentityBinding='exact-image-config'
  }elseif($Scope -ceq 'Finals' -and $Kind -ceq 'sbom'){$summary.reportIdentityBinding='original-verified-same-image-runtime-bom-not-image-config'}else{$summary.reportIdentityBinding='original-verified-rpm-stage-advisory-rootfs-not-image-config'}
  # Reuse the existing bounded coordinate-only projector in memory. Its old
  # fixture OS-partition annotations are intentionally not emitted here.
  $projection=Get-MaintainedMysqlRawPublicMetadata $safeIdentity $Data $null
  $summary.projectionAvailable=$true;$summary.rawVulnerabilityRecords=$projection.summary.rawVulnerabilityRecords
  $summary.projectedRecords=$projection.summary.projectedRecords;$summary.omittedRecords=$projection.summary.omittedRecords
  $summary.groups=$projection.summary.groups;$summary.omittedResultGroups=$projection.summary.omittedResultGroups
  $withheld=0
  # The old MySQL-only safe-ID grammar deliberately omitted Debian TEMP IDs.
  # Recover only that exact public tracker ID shape from the same bounded raw
  # record index; never expose target or any arbitrary original field.
  $rawIds=[Collections.Generic.List[object]]::new()
  foreach($result in $Data.Results){foreach($finding in @($result.Vulnerabilities)){if($null -ne $finding -and $rawIds.Count -lt 512){$rawIds.Add($finding.VulnerabilityID)}}}
  $rows=@(foreach($r in $projection.rows){
    $advisory=$r.advisoryID
    if(!$advisory -and $r.class -ceq 'os-pkgs' -and $r.type -ceq 'debian' -and $r.recordIndex -ge 0 -and $r.recordIndex -lt $rawIds.Count){
      $publicTemp=$rawIds[$r.recordIndex];if($publicTemp -is [string] -and $publicTemp -cmatch '^TEMP-[0-9]{7}-[A-F0-9]{6}$'){$advisory=$publicTemp}
    }
    # The exact parent role is public upstream. For built stages, only safe
    # distro coordinates or canonical public-advisory ecosystem coordinates are
    # emitted; unknown/local coordinates never become console output strings.
    $public=($Scope -ceq 'Parents' -or ($r.class -ceq 'os-pkgs' -and $r.type -cin @('alpine','oracle','oraclelinux','redhat','rhel','debian','ubuntu','centos','amazon','photon','rocky','alma','apk','rpm','deb')) -or
      ($r.class -ceq 'lang-pkgs' -and $r.advisoryID -and (($r.type -cin @('gobinary','gomod') -and ($r.package -ceq 'stdlib' -or $r.packagePurlCore -clike 'pkg:golang/*')) -or
      ($r.packagePurlCore -cmatch '^pkg:(?:maven|npm|pypi|cargo|composer|gem|nuget)/' -and $r.advisorySourceID -cin @('ghsa','github','nvd','osv','maven','npm','python','rustsec')))))
    if(!$r.package -or !$advisory){$public=$false}
    # Explicit project-owned/local namespace is not an upstream dependency.
    if($Scope -cin @('Stages','Finals') -and ($r.package -cmatch '(?i)(?:campuseats|sky[-_.]?(?:server|common|api))' -or $r.packagePurlCore -cmatch '(?i)(?:campuseats|sky[-_.]?(?:server|common|api))')){$public=$false}
    if(!$public){$withheld++}
    [ordered]@{recordIndex=$r.recordIndex;resultIndex=$r.resultIndex;class=$r.class;type=$r.type;coordinateWithheld=(-not $public);
      package=if($public){$r.package}else{$null};installedVersion=if($public){$r.installedVersion}else{$null};packagePurlCore=if($public){$r.packagePurlCore}else{$null};advisoryID=$advisory;severity=$r.severity;
      reportedFixedVersion=if($public){$r.reportedFixedVersion}else{$null};reportedFixedVersionState=$r.reportedFixedVersionState;reportedStatus=$r.reportedStatus;advisorySourceID=$r.advisorySourceID;
      inventoryNameMatches=$r.inventoryNameMatches;inventoryExactVersionMatches=$r.inventoryExactVersionMatches;inventoryVersionEpochRelease=if($public){$r.inventoryVersionEpochRelease}else{$null};inventoryArch=if($public){$r.inventoryArch}else{$null}}
  });$summary.withheldCoordinateRows=$withheld
  # The original gate separately synthesizes this one known public Expat row.
  # Report its observed presence without changing the original predicate/gate.
  $suppCount=0;$supplemental=@(foreach($result in $Data.Results){foreach($package in @($result.Packages)){
    if($result.Class -eq 'os-pkgs' -and $package.Name -in @('expat','libexpat','libexpat1') -and !@($result.Vulnerabilities|Where-Object VulnerabilityID -CEQ 'CVE-2025-66382').Count){
      $suppCount++;if($suppCount -le 16){[ordered]@{reason='original-known-expat-inventory';package=$package.Name;installedVersion=(Get-MysqlSafeMetadataVersion $package.Version);advisoryID='CVE-2025-66382';severity='MEDIUM';reportedFixedVersion=''}}}
  }});$summary.supplementalExpatCount=$suppCount;$summary.supplementalExpatOmittedCount=[Math]::Max(0,$suppCount-$supplemental.Count)
  return [ordered]@{summary=$summary;rows=$rows;supplemental=$supplemental}
}
function Write-InputScanPublicDiagnostic([string]$Scope,[string]$Name,[string]$Kind,$Identity,$Data,$Entry,[string]$Stage,$Gate) {
  try {
    $d=Get-InputScanPublicDiagnostic $Scope $Name $Kind $Identity $Data $Entry $Stage $Gate
    Write-Host ($d.summary|ConvertTo-Json -Compress -Depth 7)
    for($offset=0;$offset -lt $d.rows.Count;$offset+=12){
      $last=[Math]::Min($offset+11,$d.rows.Count-1)
      Write-Host ([ordered]@{schema='campuseats-parent-stage-public-scan-diagnostic-rows-v1';scope=$Scope;role=$d.summary.role;rowOffset=$offset;rows=@($d.rows[$offset..$last]);notRiskAcceptance=$true}|ConvertTo-Json -Compress -Depth 5)
    }
    if($d.supplemental.Count){Write-Host ([ordered]@{schema='campuseats-parent-stage-public-scan-diagnostic-supplemental-v1';scope=$Scope;role=$d.summary.role;rows=$d.supplemental;notRiskAcceptance=$true}|ConvertTo-Json -Compress -Depth 5)}
  } catch {Write-Host '{"schema":"campuseats-parent-stage-public-scan-diagnostic-v1","projectionAvailable":false,"originalGateUnchanged":true,"notRiskAcceptance":true}'}
}

# PR26 diagnostic continuation only. Never accept a finding as a successful
# stage, and never use the exception for master/tags/other PRs or local runs.
function Test-InputDiagnosticContinuationScope([string]$Root) {
  return ((Test-HostedMaintainedMysqlReviewScope $Root) -and $env:GITHUB_EVENT_NAME -ceq 'pull_request' -and $env:GITHUB_REF -ceq 'refs/pull/26/merge')
}
function Get-InputDiagnosticExpectedNames([string]$Scope) {
  if($Scope -ceq 'Parents'){return @('server-parent-0','server-parent-1','web-parent-0','web-parent-1','mysql-parent-0','redis-parent-0','redis-parent-1')}
  if($Scope -ceq 'Stages'){return @('server','web','mysql','redis')}
  return @()
}
function Test-ExactInputDiagnosticRows([string]$Root,[string]$Scope,$Rows,[switch]$AllowFindingDiagnosticOnly) {
  if(!(Test-HostedMaintainedMysqlReviewScope $Root)){return $false}
  $expected=@(Get-InputDiagnosticExpectedNames $Scope);$all=@($Rows)
  if(!$expected.Count -or $all.Count -ne $expected.Count){return $false}
  foreach($name in $expected){
    $matches=@($all|Where-Object name -CEQ $name);if($matches.Count -ne 1){return $false};$row=$matches[0]
    if($row.sourceRevision -cne $env:GITHUB_SHA -or [string]$row.run -cne $env:GITHUB_RUN_ID -or [string]$row.attempt -cne $env:GITHUB_RUN_ATTEMPT){return $false}
    $kind=if($Scope -ceq 'Stages' -and $name -ceq 'mysql'){'rootfs'}else{'image'}
    if($null -eq (Get-InputScanPublicIdentity $Scope $name $kind $row.identity) -or ($row.originalRawGateExit -isnot [int] -and $row.originalRawGateExit -isnot [long])){return $false}
    if(Test-ExactInputRoleReviewReceipt $Scope $row){continue}
    if($row.status -ceq 'passed' -and $null -ne $row.originalRawGateExit -and $row.originalRawGateExit -eq 0){continue}
    if($AllowFindingDiagnosticOnly -and (Test-InputDiagnosticContinuationScope $Root) -and $row.status -ceq 'findings' -and $row.reason -ceq 'Open findings require remediation and a matching re-scan.'){
      if($row.bakedMavenDiagnosticUnresolved -eq $true){
        $proof=Get-ExactBakedMavenDiagnosticProof $Root $row
        if($Scope -ceq 'Stages' -and $proof -and $row.bakedMavenDiagnosticProofSha256 -ceq $proof){continue}
      }elseif($row.originalRawGateExit -eq 1){continue}
    }
    return $false
  }
  return $true
}
function Assert-InputDiagnosticFinalClear([string]$Root) {
  if(!(Test-HostedMaintainedMysqlReviewScope $Root)){return}
  # Require every current original parent/stage role and its exact raw-zero or
  # narrow input review completion; diagnostic-only unresolved states never pass.
  # The existing public reader additionally binds all four actual final images.
  foreach($scope in @('Parents','Stages')){
    $summary=Join-Path $Root ('.local/security/stages/'+$scope.ToLowerInvariant()+'/summary.json')
    if(!(Test-Path -LiteralPath $summary -PathType Leaf)){throw 'Original parent or stage evidence is absent.'}
    $rows=@(Get-Content -LiteralPath $summary -Raw|ConvertFrom-Json)
    if(!(Test-ExactInputDiagnosticRows $Root $scope $rows)){throw 'Original parent or stage findings remain unresolved.'}
  }
  $verification=Join-Path $Root 'scripts/verification';$stages=Join-Path $Root '.local/security/stages'
  $code="import sys`nfrom pathlib import Path`nsys.path.insert(0,sys.argv[1])`ntry:`n    from public_evidence import stage_evidence`n    stage_evidence(Path(sys.argv[2]),sys.argv[3],sys.argv[4],sys.argv[5])`nexcept Exception:`n    raise SystemExit(1)"
  & python3 -B -c $code $verification $stages $env:GITHUB_SHA $env:GITHUB_RUN_ID $env:GITHUB_RUN_ATTEMPT 2>$null
  if($LASTEXITCODE -ne 0){throw 'Original current stage or helper evidence remains incomplete.'}
}
