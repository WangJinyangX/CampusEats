# Scope-only current vendor residual review; original Trivy report and gate are never rewritten.
function Test-HostedMaintainedMysqlReviewScope([string]$Root) {
  return ($env:GITHUB_ACTIONS -ceq 'true' -and $env:RUNNER_ENVIRONMENT -ceq 'github-hosted' -and
    $env:GITHUB_REPOSITORY -ceq 'WangJinyangX/CampusEats' -and $env:GITHUB_SHA -cmatch '^[a-f0-9]{40}$' -and
    $env:GITHUB_RUN_ID -cmatch '^[0-9]+$' -and $env:GITHUB_RUN_ATTEMPT -cmatch '^[0-9]+$' -and
    $env:GITHUB_WORKSPACE -and (Resolve-Path -LiteralPath $env:GITHUB_WORKSPACE).Path -ceq (Resolve-Path -LiteralPath $Root).Path)
}
function Get-SameTestedMaintainedMysqlFinalProof([string]$Root,[string]$ImageId) {
  if (!(Test-HostedMaintainedMysqlReviewScope $Root) -or $ImageId -cnotmatch '^sha256:[a-f0-9]{64}$') {throw 'Unbound hosted maintained MySQL final image.'}
  $receiptPath=Join-Path $Root '.local/security/resolved/maintained-db-fixture-build/built.json'
  $receiptSha=(Get-FileHash -LiteralPath $receiptPath -Algorithm SHA256).Hash.ToLowerInvariant()
  $built=Get-Content -LiteralPath $receiptPath -Raw | ConvertFrom-Json
  $matches=@($built.images | Where-Object service -CEQ 'mysql');$row=$matches[0]
  $daemon=(& docker info --format '{{.ID}}')-join ''
  if ($LASTEXITCODE -ne 0 -or !$daemon -or $receiptSha -cne $env:CAMPUSEATS_FIXTURE_DB_RECEIPT_SHA256 -or
      $built.format -cne 'campuseats-maintained-db-fixture-pair-v1' -or $built.source -cne $env:GITHUB_SHA -or
      $built.run -cne $env:GITHUB_RUN_ID -or $built.attempt -cne $env:GITHUB_RUN_ATTEMPT -or $built.daemon -cne $daemon -or
      $matches.Count -ne 1 -or $row.finalConfig -cne $ImageId -or $row.source -cne $env:GITHUB_SHA -or $row.platform -cne 'linux/amd64' -or
      $row.recipeSha256 -cne (Get-FileHash -LiteralPath (Join-Path $Root 'deploy/docker/mysql.Dockerfile') -Algorithm SHA256).Hash) {throw 'Final MySQL is not the same early built image.'}
  $fixtures=Get-Content -LiteralPath (Join-Path $Root '.local/security/resolved/actual-fixture-identities.json') -Raw | ConvertFrom-Json
  $items=@($fixtures.instances | Where-Object requested -CEQ 'campuseats-mysql:v1')
  if ($fixtures.source -cne $env:GITHUB_SHA -or $fixtures.errors.Count -ne 0 -or !$items.Count) {throw 'No bound same-run live MySQL fixture.'}
  foreach($item in $items){if($item.config -cne $ImageId -or $item.platform -cne 'linux/amd64' -or $item.buildReceiptSha256 -cne $receiptSha -or $item.stageArchiveSha256 -cne $row.archiveSha256 -or $item.recipeSha256 -cne $row.recipeSha256 -or $item.inputConfig -cne $row.inputConfig -or (@($item.finalDiffIds)-join ',') -cne (@($row.finalDiffIds)-join ',')){throw 'Actual live MySQL differs from final image.'}}
  $live=(& docker image inspect --format '{{.Id}}|{{.Os}}|{{.Architecture}}|{{json .RootFS.Layers}}|{{index .Config.Labels "org.opencontainers.image.revision"}}' $ImageId)-join ''
  $parts=$live.Split('|');if($LASTEXITCODE -ne 0 -or $parts.Count -ne 5 -or $parts[0] -cne $ImageId -or $parts[1] -cne 'linux' -or $parts[2] -cne 'amd64' -or (@(ConvertFrom-Json -InputObject $parts[3])-join ',') -cne (@($row.finalDiffIds)-join ',') -or $parts[4] -cne $env:GITHUB_SHA){throw 'Final MySQL physical image identity changed.'}
  return [ordered]@{schema='campuseats-maintained-db-fixture-image-identity-v1';requested='campuseats-mysql:v1';config=$ImageId;platform='linux/amd64';source=$env:GITHUB_SHA;stageArchiveSha256=$row.archiveSha256;recipeSha256=$row.recipeSha256;buildReceiptSha256=$receiptSha;actualLiveFixtureUsesBound=$items.Count}
}
function Get-ExplicitMysqlResidualTupleKey($Row) {
  return (ConvertTo-Json -InputObject @($Row.class,$Row.type,$Row.package,$Row.installedVersion,$Row.advisoryID,$Row.severity,$Row.reportedFixedVersion,$Row.reportedStatus,$Row.packagePurlCore) -Compress)
}
function Test-ExactMysqlVendorResidualReview([string]$Root,$Proof,$Data,[string]$RawGate,[int]$OriginalExit,[string]$DecisionFile) {
  $decision=[ordered]@{schema='campuseats-maintained-mysql-actual-reviewed-residual-decision-v1';actualAccepted=$false;originalGateExit=$OriginalExit;originalRawAndGatePreserved=$true;rawCount=$null;reviewedCount=0;unresolvedCount=$null;actualExpectedNotObserved=$null;actualReviewedRows=@();actualUnresolvedRows=@();notRawZero=$true;reason='identity-or-evidence-unbound'}
  try {
    $policyPath=Join-Path $Root 'scripts/verification/maintained-mysql-vendor-residual-risk-r1.json'
    $policyHash=(Get-FileHash -LiteralPath $policyPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if($policyHash -cne '7f2294a08fc5796e1b5d624f2b8e1d2133901b6b9fdec9da6fecab6faf0048ec') {throw 'Reviewed MySQL policy changed.'}
    $policy=Get-Content -LiteralPath $policyPath -Raw|ConvertFrom-Json
    if (!(Test-HostedMaintainedMysqlReviewScope $Root) -or $policy.schema -cne 'campuseats-maintained-mysql-vendor-residual-review-v1' -or
        $null -eq $Proof -or $Proof.schema -cne 'campuseats-maintained-db-fixture-image-identity-v1' -or $Proof.requested -cne 'campuseats-mysql:v1' -or
        $Proof.config -cnotmatch '^sha256:[a-f0-9]{64}$' -or $Proof.platform -cne 'linux/amd64' -or $Proof.source -cne $env:GITHUB_SHA -or
        $Proof.actualLiveFixtureUsesBound -lt 1 -or $Proof.buildReceiptSha256 -cne $env:CAMPUSEATS_FIXTURE_DB_RECEIPT_SHA256 -or
        $Proof.stageArchiveSha256 -cnotmatch '^[a-fA-F0-9]{64}$' -or $Proof.recipeSha256.ToLowerInvariant() -cne $policy.recipeSha256 -or
        (Get-FileHash -LiteralPath (Join-Path $Root 'deploy/docker/mysql.Dockerfile') -Algorithm SHA256).Hash.ToLowerInvariant() -cne $policy.recipeSha256 -or
        $Data.SchemaVersion -ne 2 -or $Data.Metadata.ImageID -cne $Proof.config) {throw 'Exact reviewed MySQL image/source/recipe is not bound.'}
    $decision.identity=$Proof;$decision.policySha256=$policyHash;$decision.reason='inventory-incomplete'
    # The pinned real recipe verifies signed vendor RPM, six installed file owners,
    # server/client owner identity and exact signed gosu runtime binary SHA. Bind the
    # report's OS package and actual linked/Python inventory to those same physical roles.
    $osShell=@($Data.Results | Where-Object {$_.Class -ceq 'os-pkgs' -and $_.Type -ceq 'oracle'} | ForEach-Object {$_.Packages} | Where-Object {$_.Name -ceq $policy.mysqlShell.name -and $_.Version -ceq $policy.mysqlShell.version -and $_.Release -ceq $policy.mysqlShell.release -and $_.Arch -ceq $policy.mysqlShell.arch})
    $gosuGroups=@($Data.Results | Where-Object {$_.Class -ceq 'lang-pkgs' -and $_.Type -ceq 'gobinary' -and $_.Target -cin @($policy.gosu.path,$policy.gosu.path.Substring(1))})
    $pyGroups=@($Data.Results | Where-Object {$_.Class -ceq 'lang-pkgs' -and $_.Type -ceq 'python-pkg' -and @($_.Packages | Where-Object {$_.Name -ceq 'cryptography' -and $_.Version -ceq $policy.mysqlShell.cryptographyVersion}).Count -eq 1})
    if($osShell.Count -ne 1 -or $gosuGroups.Count -ne 1 -or $pyGroups.Count -ne 1 -or
      @($gosuGroups[0].Packages|Where-Object {$_.Name -ceq 'stdlib' -and $_.Version -ceq 'v1.24.6'}).Count -ne 1 -or
      @($gosuGroups[0].Packages|Where-Object {$_.Name -ceq 'golang.org/x/sys' -and $_.Version -ceq $policy.gosu.xsys}).Count -ne 1 -or
      @($gosuGroups[0].Packages|Where-Object {$_.Name -ceq 'github.com/moby/sys/user' -and $_.Version -ceq $policy.gosu.mobyFixedVersion}).Count -ne 1) {throw 'Required physical vendor inventory missing or changed.'}
    $crypto=@($pyGroups[0].Packages|Where-Object {$_.Name -ceq 'cryptography' -and $_.Version -ceq $policy.mysqlShell.cryptographyVersion})[0]
    if($crypto.Identifier.PURL -and (Get-MysqlSafeMetadataPurl $crypto.Identifier.PURL) -cne 'pkg:pypi/cryptography@46.0.7'){throw 'Vendor cryptography package PURL differs.'}
    $cryptoPath=[string]$policy.mysqlShell.cryptographyPath;$cryptoDir=$cryptoPath.Substring(0,$cryptoPath.LastIndexOf('/'))
    if($crypto.FilePath -and $crypto.FilePath -cnotin @($cryptoPath,$cryptoPath.Substring(1),$cryptoDir,$cryptoDir.Substring(1))){throw 'Cryptography file role differs from pinned vendor owner.'}
    $decision.actualVendorOsAndLinkedInventoriesBound=$true
    $original=Get-Content -LiteralPath $RawGate -Raw|ConvertFrom-Json
    $rawRows=@($original.findings|Where-Object {$null -ne $_})
    if($original.count -ne $rawRows.Count -or $original.count -lt 0 -or $OriginalExit -notin @(0,1) -or ($OriginalExit -eq 0) -ne ($original.count -eq 0)) {throw 'Original raw gate identity invalid.'}
    $decision.rawCount=$original.count
    $osProjection=Get-DBFixtureOSPublicFindings $Proof $Data 'campuseats-maintained-db-helper-public-os-findings-v1'
    $projection=Get-MaintainedMysqlRawPublicMetadata $Proof $Data $osProjection
    if($projection.summary.omittedRecords -ne 0 -or $projection.summary.omittedResultGroups -ne 0 -or !$projection.summary.originalRawPartitionMatches -or
       $projection.summary.rawVulnerabilityRecords -ne $original.count -or $projection.rows.Count -ne $rawRows.Count){throw 'Original scanner projection incomplete.'}
    $policyMap=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    foreach($r in @($policy.expectedRows)){ $key=Get-ExplicitMysqlResidualTupleKey $r; if($policyMap.ContainsKey($key)){throw 'Duplicate reviewed expected tuple.'};$policyMap.Add($key,$r) }
    if($policyMap.Count -ne 70){throw 'Reviewed expected roster invalid.'}
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $accepted=[Collections.Generic.List[object]]::new();$unresolved=[Collections.Generic.List[object]]::new()
    foreach($finding in $rawRows){
      $matches=@($projection.rows|Where-Object { $_.class -ceq $finding.class -and $_.type -ceq $finding.type -and $_.advisoryID -ceq $finding.id -and $_.package -ceq $finding.package -and $_.installedVersion -ceq $finding.installedVersion -and $_.severity -ceq $finding.severity -and ([string]$_.reportedFixedVersion) -ceq ([string]$finding.fixedVersion) -and $Data.Results[$_.resultIndex].Target -ceq $finding.target })
      if($matches.Count -ne 1){$unresolved.Add([ordered]@{reason='raw-row-unprojectable-duplicate-or-supplemental'});continue}
      $r=$matches[0];$key=Get-ExplicitMysqlResidualTupleKey $r
      $safe=[ordered]@{class=$r.class;type=$r.type;package=$r.package;installedVersion=$r.installedVersion;advisoryID=$r.advisoryID;severity=$r.severity;reportedFixedVersion=$r.reportedFixedVersion;reportedStatus=$r.reportedStatus;packagePurlCore=$r.packagePurlCore}
      if(!$policyMap.ContainsKey($key) -or $r.inventoryExactVersionMatches -ne 1 -or $r.inventoryNameMatches -ne 1){$safe.reason='new-changed-or-unbound-inventory';$unresolved.Add($safe);continue}
      $expected=$policyMap[$key];$target=$Data.Results[$r.resultIndex].Target
      $roleMatches=(($expected.reviewBasis -ceq 'gosu-vendor-latest-binary' -and $target -ceq $gosuGroups[0].Target -and $r.type -ceq 'gobinary') -or ($expected.reviewBasis -ceq 'mysql-shell-vendor-latest-rpm' -and $target -ceq $pyGroups[0].Target -and $r.type -ceq 'python-pkg'))
      if(!$roleMatches -or !$seen.Add($key)){$safe.reason='wrong-physical-role-or-duplicate';$unresolved.Add($safe);continue}
      $safe.reviewBasis=$expected.reviewBasis;$accepted.Add($safe)
    }
    $decision.reviewedCount=$accepted.Count;$decision.unresolvedCount=$unresolved.Count;$decision.actualExpectedNotObserved=$policyMap.Count-$seen.Count
    $decision.actualReviewedRows=$accepted.ToArray();$decision.actualUnresolvedRows=$unresolved.ToArray();$decision.notRawZero=($original.count -ne 0)
    # A missing expected advisory is reported, never invented. New/changed or
    # duplicate actual findings remain unresolved and block only this reviewed scope.
    $decision.actualAccepted=($accepted.Count+$unresolved.Count -eq $rawRows.Count -and $unresolved.Count -eq 0)
    $decision.reason=if($decision.actualAccepted){'exact-reviewed-observed-residuals-only'}else{'new-changed-or-unbound-findings-require-review'}
  } catch {if($null -ne $decision.rawCount){$decision.unresolvedCount=$decision.rawCount}}
  $decision|ConvertTo-Json -Depth 8|Set-Content -LiteralPath $DecisionFile -Encoding utf8
  Write-Host ([ordered]@{schema=$decision.schema;actualAccepted=$decision.actualAccepted;originalGateExit=$OriginalExit;rawCount=$decision.rawCount;reviewedCount=$decision.reviewedCount;unresolvedCount=$decision.unresolvedCount;expectedNotObserved=$decision.actualExpectedNotObserved;reason=$decision.reason;notRawZero=$decision.notRawZero}|ConvertTo-Json -Compress)
  return $decision
}
