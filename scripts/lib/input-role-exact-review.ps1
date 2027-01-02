# Exact public, non-distributed input roles or pre-maintenance ancestors from one
# observed complete original scan. This classification never replaces final gates.
$script:InputRoleReviewPolicySHA='7abb3aecdf25decf10c506169798148d9d6ad11be542d2acbeb085b466795c65'
function Get-ExactInputRolePolicy([string]$Root) {
  $p=Join-Path $Root 'scripts/verification/input-role-exact-review-r1.json'
  if((Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash -cne $script:InputRoleReviewPolicySHA.ToUpperInvariant()){throw 'Exact input role policy identity differs.'}
  $policy=Get-Content -LiteralPath $p -Raw|ConvertFrom-Json -AsHashtable -Depth 30
  if($policy.schema -cne 'campuseats-exact-input-role-review-v1' -or $policy.roles.Count -ne 7 -or $policy.tupleFields.Count -ne 13){throw 'Exact input role policy incomplete.'}
  return $policy
}
function Get-InputRoleTupleKey($Values) { return (ConvertTo-Json -InputObject @($Values) -Compress -Depth 5) }
function Test-InputRoleParentIdentity($Actual,$Expected) {
  if($null -eq $Actual -or $null -eq $Expected){return $false}
  foreach($field in @('role','kind','parent','selectedManifest','config','platform','recipeSha256')){if($Actual.$field -cne $Expected.$field){return $false}}
  return $true
}
function Test-ExactInputSupplemental($actual,$expected) {
  if(@($actual).Count -ne @($expected).Count){return $false}
  $keys=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
  foreach($r in @($expected)){[void]$keys.Add((Get-InputRoleTupleKey @($r.reason,$r.package,$r.installedVersion,$r.advisoryID,$r.severity,$r.reportedFixedVersion)))}
  if($keys.Count -ne @($expected).Count){return $false}
  foreach($r in @($actual)){if(!$keys.Remove((Get-InputRoleTupleKey @($r.reason,$r.package,$r.installedVersion,$r.advisoryID,$r.severity,$r.reportedFixedVersion)))){return $false}}
  return ($keys.Count -eq 0)
}
function Get-ExactInputCopyProof([string]$Out,[string]$Name,$Identity,$Policy) {
  $p=Join-Path $Out ($Name+'-copy-identity.json');if(!(Test-Path -LiteralPath $p -PathType Leaf)){return $null}
  $copy=Get-Content -LiteralPath $p -Raw|ConvertFrom-Json -Depth 12
  $edges=$Policy.stageCopiedEdges[$Name]
  if($copy.stage -cne $Identity.inputConfig -or $copy.final -cne $Identity.finalConfig -or @($copy.copies).Count -ne $edges.Count){return $null}
  foreach($edge in $edges){$matches=@($copy.copies|Where-Object {$_.source -ceq $edge[0] -and $_.destination -ceq $edge[1]});if($matches.Count -ne 1 -or $matches[0].entries -le 0 -or $matches[0].sha256 -cnotmatch '^[a-f0-9]{64}$'){return $null}}
  return ((Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant())
}
function Write-WebInputProofStatus([ValidateSet('stock','dcloud')][string]$Kind,[ValidateSet('owner-receipt-missing','owner-context-or-flags-differ','original-report-or-gate-hash-differs','actual-stock-manifest-differs','required-copy-or-h5-receipt-missing','old-coordinate-inventory-differs','physical-public-owner-differs','physical-manifest-differs','same-copy-identity-differs','h5-copy-origin-proof-not-qualified','exact-proof')][string]$Reason) {
  # Safe fixed text only; no raw names, paths, receipt body or arbitrary error.
  Write-Host ([ordered]@{schema='campuseats-web-input-role-proof-diagnostic-v1';proof=$Kind;reasonCode=$Reason;actualAvailable=($Reason -ceq 'exact-proof');notRiskAcceptance=$true}|ConvertTo-Json -Compress)
}
function Get-WebStageStockMultiplicityProof([string]$Root,[string]$Out,$Identity,$Policy) {
  $p=Join-Path $Out 'web-old-package-ownership.json';if(!(Test-Path -LiteralPath $p -PathType Leaf)){Write-WebInputProofStatus stock 'owner-receipt-missing';return $null}
  $proof=Get-Content -LiteralPath $p -Raw|ConvertFrom-Json
  if($proof.schema -cne 'campuseats-web-stage-old-public-package-ownership-v1' -or $proof.source -cne $env:GITHUB_SHA -or [string]$proof.run -cne $env:GITHUB_RUN_ID -or [string]$proof.attempt -cne $env:GITHUB_RUN_ATTEMPT -or $proof.stage -cne $Identity.inputConfig -or $proof.final -cne $Identity.finalConfig -or $proof.archiveSha256 -cne $Identity.archiveSha256 -or $proof.recipeSha256 -cne $Identity.recipeSha256 -or $proof.actualThreeExactInheritedStockPhysical -isnot [bool] -or !$proof.actualThreeExactInheritedStockPhysical -or $proof.notRiskAcceptanceOfOldCoordinates -ne $true -or $proof.originalGateUnchanged -ne $true){Write-WebInputProofStatus stock 'owner-context-or-flags-differ';return $null}
  if((Get-FileHash -LiteralPath (Join-Path $Out 'web.json') -Algorithm SHA256).Hash.ToLowerInvariant() -cne $proof.rawReportSha256 -or (Get-FileHash -LiteralPath (Join-Path $Out 'web-findings.json') -Algorithm SHA256).Hash.ToLowerInvariant() -cne $proof.gateSha256){Write-WebInputProofStatus stock 'original-report-or-gate-hash-differs';return $null}
  $stocks=$Policy.webStageSpecificInheritedMultiplicity
  foreach($row in $stocks.threeExactRows){
    $name=$row.stageTuple[2];$v=$row.stageTuple[3];$actual=$proof.stockPackages.$name
    if($actual.path -cne $row.stockPath -or $actual.manifest.name -cne $name -or $actual.manifest.version -cne $v -or $actual.manifest.bytes -le 0 -or $actual.manifest.sha256 -cnotmatch '^[a-f0-9]{64}$' -or $actual.npmOwnerManifest.name -cne 'npm' -or $actual.npmOwnerManifest.version -cne $stocks.stockNpmVersion -or $actual.npmOwnerManifest.sha256 -cnotmatch '^[a-f0-9]{64}$'){Write-WebInputProofStatus stock 'actual-stock-manifest-differs';return $null}
  }
  Write-WebInputProofStatus stock 'exact-proof'
  return ((Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant())
}
function Get-WebStageDcloudBuildProof([string]$Out,$Identity,$Policy) {
  $scope=$Policy.webStageDcloudExactBundledBuildScope
  $loc=Join-Path $Out 'web-old-package-ownership.json';$copyPath=Join-Path $Out 'web-copy-identity.json';$h5Path=Join-Path $Out 'baked-web-h5-bundle-origin.json'
  if(!(Test-Path -LiteralPath $loc -PathType Leaf) -or !(Test-Path -LiteralPath $copyPath -PathType Leaf) -or !(Test-Path -LiteralPath $h5Path -PathType Leaf)){Write-WebInputProofStatus dcloud 'required-copy-or-h5-receipt-missing';return $null}
  $p=Get-Content -LiteralPath $loc -Raw|ConvertFrom-Json
  if($p.schema -cne 'campuseats-web-stage-old-public-package-ownership-v1' -or $p.source -cne $env:GITHUB_SHA -or [string]$p.run -cne $env:GITHUB_RUN_ID -or [string]$p.attempt -cne $env:GITHUB_RUN_ATTEMPT -or $p.stage -cne $Identity.inputConfig -or $p.final -cne $Identity.finalConfig -or $p.archiveSha256 -cne $Identity.archiveSha256 -or $p.recipeSha256 -cne $Identity.recipeSha256 -or $p.originalGateUnchanged -ne $true -or $p.notRiskAcceptanceOfOldCoordinates -ne $true -or @($p.oldPackageDiagnostics).Count -ne 4){Write-WebInputProofStatus dcloud 'owner-context-or-flags-differ';return $null}
  if((Get-FileHash -LiteralPath (Join-Path $Out 'web.json') -Algorithm SHA256).Hash.ToLowerInvariant() -cne $p.rawReportSha256 -or (Get-FileHash -LiteralPath (Join-Path $Out 'web-findings.json') -Algorithm SHA256).Hash.ToLowerInvariant() -cne $p.gateSha256){Write-WebInputProofStatus dcloud 'original-report-or-gate-hash-differs';return $null}
  foreach($expected in $scope.manifests){
    $match=@($p.oldPackageDiagnostics|Where-Object {$_.purl -ceq $expected.purl -and $_.package -ceq $expected.package -and $_.version -ceq $expected.version})
    if($match.Count -ne 1 -or $match[0].actualRawRows -ne $expected.rawCount -or $match[0].unresolvedOwner -isnot [bool] -or $match[0].unresolvedOwner -or $match[0].knownPublicLocationCount -ne 1 -or @($match[0].locations).Count -ne 1 -or $match[0].inventoryMatchCounts.Count -ne 1 -or ($match[0].inventoryMatchCounts[0] -join ',') -cne ($expected.inventoryMatchCounts[0] -join ',')){Write-WebInputProofStatus dcloud 'old-coordinate-inventory-differs';return $null}
    $row=$match[0].locations[0]
    if($row.role -cne 'client' -or $row.lockOwner -cne $scope.currentOwner -or $row.ownerExpectedVersion -cne $scope.currentOwnerVersion -or $row.locationKind -cne 'fixed-package-manifest-locator'){Write-WebInputProofStatus dcloud 'physical-public-owner-differs';return $null}
    foreach($kind in @('actualOwnerManifest','actualOldManifest')){foreach($field in @('name','version','bytes','sha256')){if($row.$kind.$field -cne $expected.$kind.$field){Write-WebInputProofStatus dcloud 'physical-manifest-differs';return $null}}}
  }
  $copy=Get-Content -LiteralPath $copyPath -Raw|ConvertFrom-Json
  $edge=@($copy.copies|Where-Object {$_.source -ceq '/workspace/frontend/client/dist/build/h5' -and $_.destination -ceq '/usr/share/nginx/html/app'})
  if($edge.Count -ne 1 -or $copy.stage -cne $Identity.inputConfig -or $copy.final -cne $Identity.finalConfig){Write-WebInputProofStatus dcloud 'same-copy-identity-differs';return $null}
  $h5=$edge[0].h5BundleRoleProof
  if($h5.schema -cne 'campuseats-actual-h5-bundle-copy-origin-v1' -or $h5.actualAccepted -isnot [bool] -or !$h5.actualAccepted -or $h5.stage -cne $Identity.inputConfig -or $h5.final -cne $Identity.finalConfig -or $h5.actualAllDeliveredJavaScriptCovered -ne $true -or $h5.notUniversalAbsenceOfCompilerInfluence -ne $true -or ($h5.actualOwnerModules -isnot [int] -and $h5.actualOwnerModules -isnot [long]) -or ($h5.actualModuleRecords -isnot [int] -and $h5.actualModuleRecords -isnot [long]) -or $h5.actualOwnerModules -lt 0 -or $h5.actualOwnerModules -gt $h5.actualModuleRecords -or ($h5.actualQualifiedOtherOwnerModules -isnot [int] -and $h5.actualQualifiedOtherOwnerModules -isnot [long]) -or $h5.actualQualifiedOtherOwnerModules -ne $h5.actualOwnerModules -or $h5.actualUnqualifiedOwnerModules -ne 0 -or $h5.actualOldSubtreeModules -ne 0 -or @($h5.actualOwnerModuleProofs).Count -ne $h5.actualOwnerModules -or $h5.actualDirectOwnerMarkers -ne 0 -or $h5.actualUnboundJavaScript -ne 0 -or $h5.actualChunkCount -le 0 -or $h5.actualModuleRecords -le 0 -or $h5.actualLicenseBytes -le 0 -or $h5.actualLicenseSha256 -cnotmatch '^[a-f0-9]{64}$' -or (Get-FileHash -LiteralPath $h5Path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $h5.receiptSha256){Write-WebInputProofStatus dcloud 'h5-copy-origin-proof-not-qualified';return $null}
  foreach($module in @($h5.actualOwnerModuleProofs)){
    $exactVueShared=$module.publicFile -ceq 'node_modules/@vue/shared/dist/shared.esm-bundler.js'
    if($module.publicFile -cnotmatch '^[A-Za-z0-9@._+\-]+(?:/[A-Za-z0-9@._+\-]+)*\.(?:js|mjs|cjs|ts|json)$' -or @($module.publicFile.Split('/')|Where-Object {$_ -cin @('.','..')}).Count -or $module.publicFile -cmatch '^lib/(?:dom2|vapor)/' -or (!$exactVueShared -and $module.publicFile -cmatch '(?:^|/)(?:node_modules|vendor|bundled|bundle)(?:/|$)|\.min\.') -or $module.sourceBytes -le 0 -or $module.sourceBytes -gt 262144 -or $module.transformedBytes -le 0 -or $module.transformedBytes -gt 262144 -or $module.sourceSha256 -cnotmatch '^[a-f0-9]{64}$' -or $module.transformedSha256 -cnotmatch '^[a-f0-9]{64}$' -or $module.oldMarkerCount -ne 0){Write-WebInputProofStatus dcloud 'h5-copy-origin-proof-not-qualified';return $null}
    if($exactVueShared){
      $nested=$module.nestedPublicPackage
      if($nested.name -cne '@vue/shared' -or $nested.version -cne '3.4.21' -or $nested.manifestBytes -ne 1082 -or $nested.manifestSha256 -cne '85a8b32bb4a95752a7f958c7668bd69d656823f6401b76cbbb5921b4144c264c' -or $module.sourceBytes -ne 20762 -or $module.sourceSha256 -cne '84052e948a75e01a987b726c7fafa042e0911348c22168252644bf9146f9cef9'){Write-WebInputProofStatus dcloud 'h5-copy-origin-proof-not-qualified';return $null}
    }elseif($null -ne $module.nestedPublicPackage){Write-WebInputProofStatus dcloud 'h5-copy-origin-proof-not-qualified';return $null}
  }
  Write-WebInputProofStatus dcloud 'exact-proof'
  return [ordered]@{ownerReceiptSha256=(Get-FileHash -LiteralPath $loc -Algorithm SHA256).Hash.ToLowerInvariant();h5ReceiptSha256=$h5.receiptSha256}
}
function Get-ExactInputRoleReview([string]$Root,[string]$Out,[string]$Scope,[string]$Name,[string]$Kind,$Identity,$Data,$Entry,$Gate) {
  if(!(Test-HostedMaintainedMysqlReviewScope $Root) -or $Scope -cnotin @('Parents','Stages') -or $Gate -ne 1){return $null}
  $policy=Get-ExactInputRolePolicy $Root
  $role=if($Scope -ceq 'Parents'){$Name}else{$policy.linkedStageParent[$Name]}
  if(!$role -or !$policy.roles.Contains($role)){return $null};$expected=$policy.roles[$role]
  $d=Get-InputScanPublicDiagnostic $Scope $Name $Kind $Identity $Data $Entry 'original-vulnerability-gate' $Gate
  $s=$d.summary
  if(!$s.projectionAvailable -or $s.reportIdentityBinding -cne 'exact-image-config' -or $s.omittedRecords -ne 0 -or $s.omittedResultGroups -ne 0 -or $s.supplementalExpatOmittedCount -ne 0 -or @($d.rows).Count -ne $s.rawVulnerabilityRecords -or $s.projectedRecords -ne $s.rawVulnerabilityRecords){return $null}
  if($Scope -ceq 'Parents') {
    if(!(Test-InputRoleParentIdentity $s.identity $expected.identity) -or $s.rawVulnerabilityRecords -ne $expected.rawCount -or $s.withheldCoordinateRows -ne 0 -or !(Test-ExactInputSupplemental $d.supplemental $expected.supplemental)){return $null}
    $copySha=$null
  }else{
    if($s.identity.recipeSha256 -cne $expected.identity.recipeSha256 -or $Kind -cne 'image'){return $null}
    # The exact original same-run parent was already checked; a current candidate
    # may remove inherited rows, but no new or changed row is inherited by name.
    $parentsPath=Join-Path $Root '.local/security/stages/parents/summary.json';if(!(Test-Path -LiteralPath $parentsPath -PathType Leaf)){return $null}
    $parents=@(Get-Content -LiteralPath $parentsPath -Raw|ConvertFrom-Json);$p=@($parents|Where-Object name -CEQ $role)
    if($p.Count -ne 1 -or $p[0].sourceRevision -cne $env:GITHUB_SHA -or [string]$p[0].run -cne $env:GITHUB_RUN_ID -or [string]$p[0].attempt -cne $env:GITHUB_RUN_ATTEMPT -or !(Test-InputRoleParentIdentity (Get-InputScanPublicIdentity 'Parents' $role 'image' $p[0].identity) $expected.identity)){return $null}
    $copySha=Get-ExactInputCopyProof $Out $Name $Identity $policy;if(!$copySha){return $null}
    # The supplemental inventory predicate is separate from raw advisories.
    if(!(Test-ExactInputSupplemental $d.supplemental $expected.supplemental) -and @($d.supplemental).Count -ne 0){return $null}
  }
  $gatePath=Join-Path $Out ($Name+'-findings.json');$reportPath=Join-Path $Out ($Name+'.json')
  $original=Get-Content -LiteralPath $gatePath -Raw|ConvertFrom-Json
  if($original.count -ne ($s.rawVulnerabilityRecords+@($d.supplemental).Count) -or @($original.findings).Count -ne $original.count){return $null}
  $known=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
  foreach($t in $expected.tuples){if(!$known.Add((Get-InputRoleTupleKey $t))){return $null}}
  $matched=0;$pendingJar=0;$webMultiplicityRows=0;$webMultiplicityProof=$null;$webDcloudRows=0;$webDcloudProof=$null
  $dcloudKnown=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
  if($Scope -ceq 'Stages' -and $Name -ceq 'web'){
    $webMultiplicityProof=Get-WebStageStockMultiplicityProof $Root $Out $Identity $policy
    $webDcloudProof=Get-WebStageDcloudBuildProof $Out $Identity $policy
    if($webDcloudProof){foreach($t in $policy.webStageDcloudExactBundledBuildScope.sixteenExactTuples){if(!$dcloudKnown.Add((Get-InputRoleTupleKey $t))){return $null}}}
  }
  foreach($r in $d.rows){
    if($r.coordinateWithheld){
      # Only the two previously observed server JAR records may be held pending;
      # never accepted by this count. Baked proof must bind each actual JAR later.
      if($Scope -ceq 'Stages' -and $Name -ceq 'server' -and $r.class -ceq 'lang-pkgs' -and $r.type -ceq 'jar'){$pendingJar++;continue};return $null
    }
    if($r.inventoryExactVersionMatches -ne 1 -or !$r.package -or !$r.advisoryID){return $null}
    $key=Get-InputRoleTupleKey @(foreach($field in $policy.tupleFields){$r.$field})
    if(!$known.Remove($key)){
      # Exactly three observed inherited stock npm tuples, with only the
      # name multiplicity 1->3 changed, the version still unique and actual
      # fixed stock npm package manifests bound to this same scan and stage.
      if($webDcloudProof -and $dcloudKnown.Remove($key)){$webDcloudRows++;continue}
      if(!$webMultiplicityProof){return $null}
      $variant=@($policy.webStageSpecificInheritedMultiplicity.threeExactRows|Where-Object {(Get-InputRoleTupleKey $_.stageTuple) -ceq $key})
      if($variant.Count -ne 1 -or !$known.Remove((Get-InputRoleTupleKey $variant[0].parentTuple))){return $null}
      $webMultiplicityRows++
    };$matched++
  }
  if($webDcloudRows -notin @(0,16)){return $null}
  if($Scope -ceq 'Parents' -and ($known.Count -ne 0 -or $pendingJar -ne 0)){return $null}
  if($Scope -ceq 'Stages' -and ($pendingJar -notin @(0,2) -or $pendingJar -ne $s.withheldCoordinateRows)){return $null}
  return [ordered]@{schema='campuseats-exact-input-role-scope-v1';policySha256=$script:InputRoleReviewPolicySHA;classification=if($Scope -ceq 'Parents'){$expected.classification}else{'linked-stage-input'};parentRole=$role;rawCount=$s.rawVulnerabilityRecords;matchedKnownRows=$matched;pendingBakedJarRows=$pendingJar;webStockMultiplicityRows=$webMultiplicityRows;webStockMultiplicityProofSha256=if($webMultiplicityRows){$webMultiplicityProof}else{$null};webDcloudRows=$webDcloudRows;webDcloudOwnerProofSha256=if($webDcloudRows){$webDcloudProof.ownerReceiptSha256}else{$null};webDcloudH5ProofSha256=if($webDcloudRows){$webDcloudProof.h5ReceiptSha256}else{$null};supplementalCount=@($d.supplemental).Count;originalGateExit=1;rawReportSha256=(Get-FileHash -LiteralPath $reportPath -Algorithm SHA256).Hash.ToLowerInvariant();gateSha256=(Get-FileHash -LiteralPath $gatePath -Algorithm SHA256).Hash.ToLowerInvariant();copyIdentitySha256=$copySha;actualAccepted=($Scope -ceq 'Parents');notRawZero=$true;requiresActualFinalQualification=$true;noClaimOfNoCompatibleFix=$true}
}
function Complete-ExactInputStageReview([string]$Root,[string]$Out,$Entry) {
  $r=$Entry.inputScopeReview;if($null -eq $r -or $r.classification -cne 'linked-stage-input' -or $Entry.originalRawGateExit -ne 1){return}
  if($r.pendingBakedJarRows -ne 0){
    $p=Join-Path $Out 'baked-server-trivy-reviewed-jar-applicability.json';if(!(Test-Path -LiteralPath $p -PathType Leaf)){return}
    $j=Get-Content -LiteralPath $p -Raw|ConvertFrom-Json
    if($Entry.name -cne 'server' -or $r.pendingBakedJarRows -ne 2 -or $j.schema -cne 'campuseats-baked-maven-reviewed-trivy-jar-v1' -or $j.source -cne $env:GITHUB_SHA -or [string]$j.run -cne $env:GITHUB_RUN_ID -or [string]$j.attempt -cne $env:GITHUB_RUN_ATTEMPT -or $j.stage -cne $Entry.identity.inputConfig -or $j.final -cne $Entry.identity.finalConfig -or $j.archiveSha256 -ine $Entry.identity.archiveSha256 -or $j.recipeSha256 -ine $Entry.identity.recipeSha256 -or $j.originalImageGateExit -ne 1 -or $j.rawJarRecords -ne 2 -or $j.exactInapplicableJarRecords -ne 2 -or $j.unresolvedJarRecords -ne 0 -or $j.actualAccepted -cne $true -or $j.notRawZero -cne $true -or $j.rawReportSha256 -cne $r.rawReportSha256 -or $j.gateSha256 -cne $r.gateSha256 -or $j.bakedReviewSha256 -cnotmatch '^[a-f0-9]{64}$'){return}
    $bakedPath=Join-Path $Out 'baked-server-maven-descriptor-applicability.json'
    if(!(Test-Path -LiteralPath $bakedPath -PathType Leaf) -or (Get-FileHash -LiteralPath $bakedPath -Algorithm SHA256).Hash.ToLowerInvariant() -cne $j.bakedReviewSha256){return}
    $baked=Get-Content -LiteralPath $bakedPath -Raw|ConvertFrom-Json
    if($baked.schema -cne 'campuseats-baked-maven-exact-reviewed-subset-v1' -or $baked.source -cne $j.source -or [string]$baked.run -cne [string]$j.run -or [string]$baked.attempt -cne [string]$j.attempt -or $baked.stage -cne $j.stage -or $baked.final -cne $j.final -or $baked.archiveSha256 -cne $j.archiveSha256 -or $baked.recipeSha256 -cne $j.recipeSha256 -or $baked.actualAccepted -isnot [bool] -or !$baked.actualAccepted -or $baked.notRawZero -isnot [bool] -or !$baked.notRawZero -or $baked.applicableOrUnknownPairs -ne 0){return}
    $r.bakedJarReviewSha256=(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant();$r.actualBakedJarRows=2
  }else{$r.actualBakedJarRows=0}
  if($r.matchedKnownRows+$r.actualBakedJarRows+$r.webDcloudRows -ne $r.rawCount){return}
  $r.actualAccepted=$true;$r.originalBakedAndCopyGatesCompleted=$true
  $Entry.status='reviewed-exact-linked-stage-input';$Entry.reason=$null
}
function Test-ExactInputRoleReviewReceipt([string]$Scope,$Row) {
  $r=$Row.inputScopeReview
  if($null -eq $r -or $r.schema -cne 'campuseats-exact-input-role-scope-v1' -or $r.policySha256 -cne $script:InputRoleReviewPolicySHA -or $r.actualAccepted -isnot [bool] -or !$r.actualAccepted -or $r.notRawZero -isnot [bool] -or !$r.notRawZero -or $r.requiresActualFinalQualification -ne $true -or $Row.originalRawGateExit -ne 1 -or $r.originalGateExit -ne 1 -or $r.rawReportSha256 -cnotmatch '^[a-f0-9]{64}$' -or $r.gateSha256 -cnotmatch '^[a-f0-9]{64}$'){return $false}
  if($Scope -ceq 'Parents'){return ($Row.status -ceq ('reviewed-exact-'+$r.classification) -and $r.classification -cin @('nondistributed-build-parent','pre-maintenance-runtime-parent','pre-maintenance-copied-binary-source-parent') -and $r.parentRole -ceq $Row.name -and $r.pendingBakedJarRows -eq 0 -and $r.rawCount -eq $r.matchedKnownRows)}
  return ($Scope -ceq 'Stages' -and $Row.status -ceq 'reviewed-exact-linked-stage-input' -and $r.classification -ceq 'linked-stage-input' -and $r.copyIdentitySha256 -cmatch '^[a-f0-9]{64}$' -and $r.originalBakedAndCopyGatesCompleted -eq $true -and $r.rawCount -eq ($r.matchedKnownRows+$r.actualBakedJarRows+$r.webDcloudRows) -and ($r.webDcloudRows -eq 0 -or ($Row.name -ceq 'web' -and $r.webDcloudRows -eq 16 -and $r.webDcloudOwnerProofSha256 -cmatch '^[a-f0-9]{64}$' -and $r.webDcloudH5ProofSha256 -cmatch '^[a-f0-9]{64}$')) -and ($r.actualBakedJarRows -eq 0 -or ($Row.name -ceq 'server' -and $r.actualBakedJarRows -eq 2 -and $r.bakedJarReviewSha256 -cmatch '^[a-f0-9]{64}$')))
}

function Get-ExactBakedMavenDiagnosticProof([string]$Root,$Entry) {
  if(!(Test-InputDiagnosticContinuationScope $Root) -or $Entry.name -cne 'server' -or $Entry.originalRawGateExit -notin @(0,1)){return $null}
  $p=Join-Path $Root '.local/security/stages/stages/baked-server-maven-review-unresolved.json';if(!(Test-Path -LiteralPath $p -PathType Leaf)){return $null}
  $j=Get-Content -LiteralPath $p -Raw|ConvertFrom-Json
  if($j.schema -cne 'campuseats-baked-maven-reviewed-subset-unresolved-v1' -or $j.source -cne $env:GITHUB_SHA -or [string]$j.run -cne $env:GITHUB_RUN_ID -or [string]$j.attempt -cne $env:GITHUB_RUN_ATTEMPT -or $j.stage -cne $Entry.identity.inputConfig -or $j.final -cne $Entry.identity.finalConfig -or $j.archiveSha256 -ine $Entry.identity.archiveSha256 -or $j.recipeSha256 -ine $Entry.identity.recipeSha256 -or $j.actualAccepted -isnot [bool] -or $j.actualAccepted -or $j.diagnosticContinuationOnly -isnot [bool] -or !$j.diagnosticContinuationOnly -or $j.finalMustReject -isnot [bool] -or !$j.finalMustReject -or $j.rawScannerExit -ne 1 -or $j.rawPairs -le 0 -or $j.actualBakedCoordinates -le 0 -or $j.completeRawBatches -le 0 -or $j.bakedRawSha256 -cnotmatch '^[a-f0-9]{64}$' -or $j.bakedCopyIdentitySha256 -cnotmatch '^[a-f0-9]{64}$'){return $null}
  return ((Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant())
}
