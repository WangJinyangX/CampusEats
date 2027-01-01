# Public evidence only for three original stock CI fixtures; no Docker, registry,
# network or file reads. Input is the already recorded live fixture identity and
# the same already parsed full original scanner report.
function Get-PublicStockFixtureProof([object[]]$Rows,[string]$Config) {
  if (!$Rows.Count -or $Config -cnotmatch '^sha256:[0-9a-f]{64}$') { return $null }
  $requested=$Rows[0].requested
  $repository = switch -CaseSensitive ($requested) {
    'mysql:8.4' {'library/mysql'}
    'redis:7.4-alpine' {'library/redis'}
    'testcontainers/ryuk:0.14.0' {'testcontainers/ryuk'}
    default {return $null}
  }
  if (!$repository) {return $null}
  $pathPattern=if ($repository -ceq 'library/mysql') {'(?:library/)?mysql'} elseif ($repository -ceq 'library/redis') {'(?:library/)?redis'} else {'testcontainers/ryuk'}
  $pattern='^(?:(?:docker\.io|index\.docker\.io)/)?'+$pathPattern+'@(sha256:[0-9a-f]{64})$'
  $boundDigest=$null
  foreach ($row in $Rows) {
    if ($row.requested -cne $requested -or $row.config -cne $Config -or $row.platform -cne 'linux/amd64') {return $null}
    $digests=@(foreach ($ref in @($row.registryRefs)) {if ($ref -is [string] -and $ref -cmatch $pattern) {$Matches[1]}})
    $digests=@($digests | Sort-Object -CaseSensitive -Unique)
    if ($digests.Count -ne 1) {return $null}
    if ($null -eq $boundDigest) {$boundDigest=$digests[0]}
    elseif ($boundDigest -cne $digests[0]) {return $null}
  }
  if ($boundDigest -cnotmatch '^sha256:[0-9a-f]{64}$') {return $null}
  return [ordered]@{schema='campuseats-stock-helper-image-identity-v1';requested=$requested;repository=$repository;
    officialRepoDigest=('docker.io/'+$repository+'@'+$boundDigest);config=$Config;platform='linux/amd64';actualLiveFixtureUsesBound=$Rows.Count}
}

function Test-ExactStockRyukAvailableEvidenceScope($Proof,$Data) {
  # This limitation is not the separately maintained Ryuk upstream Alpine test
  # asset. Bind the real observed stock image and only the missing linked class.
  if ($null -eq $Proof -or $null -eq $Data -or
      $Proof.schema -cne 'campuseats-stock-helper-image-identity-v1' -or
      $Proof.requested -cne 'testcontainers/ryuk:0.14.0' -or $Proof.repository -cne 'testcontainers/ryuk' -or
      $Proof.platform -cne 'linux/amd64' -or $Proof.actualLiveFixtureUsesBound -lt 1 -or
      $Proof.officialRepoDigest -cnotmatch '^docker\.io/testcontainers/ryuk@sha256:[0-9a-f]{64}$' -or
      $Proof.config -cnotmatch '^sha256:[0-9a-f]{64}$' -or $Data.Metadata.ImageID -cne $Proof.config -or
      ($Data.SchemaVersion -isnot [int] -and $Data.SchemaVersion -isnot [long]) -or $Data.SchemaVersion -ne 2) {return $false}
  if ($null -ne $Data.Results -and $Data.Results -isnot [array]) {return $false}
  if ($null -ne $Data.Results) {
    foreach ($r in $Data.Results) {
      if ($null -eq $r -or $r -isnot [pscustomobject] -or $r.Class -isnot [string] -or !$r.Class) {return $false}
      foreach ($v in @($r.Vulnerabilities)) {
        if ($null -ne $v -and ($v -isnot [pscustomobject] -or $v.VulnerabilityID -isnot [string] -or
            [string]::IsNullOrWhiteSpace($v.VulnerabilityID) -or $v.Severity -notin @('UNKNOWN','LOW','MEDIUM','HIGH','CRITICAL'))) {return $false}
      }
    }
  }
  if ($Data.Metadata.OS.Family -and !@($Data.Results | Where-Object { $_.Class -ceq 'os-pkgs' } |
      ForEach-Object { $_.Packages } | Where-Object { $_ -is [pscustomobject] -and $_.Name -is [string] -and $_.Version -is [string] -and
        ![string]::IsNullOrWhiteSpace($_.Name) -and ![string]::IsNullOrWhiteSpace($_.Version) }).Count) {return $false}
  $go=@($Data.Results | Where-Object { $_.Class -ceq 'lang-pkgs' -and $_.Type -ceq 'gobinary' })
  return (-not @($go | ForEach-Object { $_.Packages } | Where-Object { $_.Name -and $_.Version }).Count)
}

function Get-StockOSPublicFindings($Proof,$Data) {
  # Public package coordinates are emitted only for actual known stock DB
  # fixture identities and inventory-bound OS package records, never arbitrary
  # image names, raw targets, filesystem paths, descriptions or report bodies.
  if ($null -eq $Proof -or $Proof.requested -cnotin @('mysql:8.4','redis:7.4-alpine') -or
      $null -eq $Data -or $Data.SchemaVersion -ne 2 -or $Data.Metadata.ImageID -cne $Proof.config) {return $null}
  return Get-DBFixtureOSPublicFindings $Proof $Data 'campuseats-stock-db-helper-public-os-findings-v1'
}

function Get-MaintainedDBOSPublicFindings($Proof,$Data) {
  if($null -eq $Proof -or $Proof.schema -cne 'campuseats-maintained-db-fixture-image-identity-v1' -or $Proof.requested -cnotin @('campuseats-mysql:v1','campuseats-redis:v1') -or $Proof.platform -cne 'linux/amd64' -or $Proof.config -cnotmatch '^sha256:[a-f0-9]{64}$' -or $Proof.source -cnotmatch '^[a-f0-9]{40}$' -or $Proof.actualLiveFixtureUsesBound -lt 1 -or $Proof.buildReceiptSha256 -cnotmatch '^[a-f0-9]{64}$' -or $Proof.stageArchiveSha256 -cnotmatch '^[A-Fa-f0-9]{64}$' -or $null -eq $Data -or $Data.SchemaVersion -ne 2 -or $Data.Metadata.ImageID -cne $Proof.config){return $null}
  $projection=Get-DBFixtureOSPublicFindings $Proof $Data 'campuseats-maintained-db-helper-public-os-findings-v1'
  if ($Proof.requested -ceq 'campuseats-mysql:v1' -and $projection.unknownOrOtherRawRecords -gt 0) {
    try {
      $diagnostic=Get-MaintainedMysqlRawPublicMetadata $Proof $Data $projection
      Write-Host ($diagnostic.summary | ConvertTo-Json -Compress -Depth 5)
      for ($offset=0; $offset -lt $diagnostic.rows.Count; $offset+=12) {
        $last=[Math]::Min($offset+11,$diagnostic.rows.Count-1)
        Write-Host ([ordered]@{schema='campuseats-maintained-mysql-public-raw-metadata-rows-v1';identity=$Proof;rowOffset=$offset;
          rows=@($diagnostic.rows[$offset..$last]);notRiskAcceptance=$true} | ConvertTo-Json -Compress -Depth 5)
      }
    } catch {Write-Host '{"schema":"campuseats-maintained-mysql-public-raw-metadata-v1","projectionAvailable":false,"notRiskAcceptance":true}'}
  }
  return $projection
}

function Get-DBFixtureOSPublicFindings($Proof,$Data,[string]$Schema) {
  $rows=[Collections.Generic.List[object]]::new()
  $unknown=0
  $knownTypes=@('alpine','oracle','oraclelinux','redhat','rhel','debian','ubuntu','centos','amazon','photon','rocky','alma','apk','rpm','deb')
  $versionPattern='^[0-9][0-9A-Za-z.+:~_\-]{0,127}$'
  $fixedPattern='^(?:[0-9][0-9A-Za-z.+:~_\-]{0,127})(?:, ?[0-9][0-9A-Za-z.+:~_\-]{0,127}){0,5}$'
  foreach ($result in @($Data.Results)) {
    foreach ($v in @($result.Vulnerabilities)) {
      if ($null -eq $v) {continue}
      if ($result.Class -cne 'os-pkgs' -or $result.Type -cnotin $knownTypes -or
          $v.PkgName -isnot [string] -or $v.PkgName -cnotmatch '^[A-Za-z0-9][A-Za-z0-9+_.\-]{0,127}$' -or
          $v.InstalledVersion -isnot [string] -or $v.InstalledVersion -cnotmatch $versionPattern -or
          $v.VulnerabilityID -isnot [string] -or $v.VulnerabilityID -cnotmatch '^(?:CVE-[0-9]{4}-[0-9]{4,12}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})$' -or
          $v.Severity -cnotin @('UNKNOWN','LOW','MEDIUM','HIGH','CRITICAL')) {$unknown++;continue}
      if ($null -ne $v.FixedVersion -and $v.FixedVersion -cne '' -and ($v.FixedVersion -isnot [string] -or $v.FixedVersion -cnotmatch $fixedPattern)) {$unknown++;continue}
      $matched=@(foreach ($pkg in @($result.Packages)) {
        if ($null -eq $pkg -or $pkg.Name -cne $v.PkgName -or $pkg.Version -isnot [string]) {continue}
        $versions=@($pkg.Version)
        if ($pkg.Release -is [string] -and $pkg.Release) {$versions+=($pkg.Version+'-'+$pkg.Release)}
        if ($null -ne $pkg.Epoch -and [string]$pkg.Epoch -cmatch '^[0-9]{1,8}$') {$versions+=@($versions | ForEach-Object {([string]$pkg.Epoch)+':'+$_})}
        if ($v.InstalledVersion -cin $versions) {$pkg}
      })
      if ($matched.Count -ne 1 -or $rows.Count -ge 512) {$unknown++;continue}
      $rows.Add([ordered]@{class='os-pkgs';type=$result.Type;package=$v.PkgName;installedVersion=$v.InstalledVersion;
        advisoryID=$v.VulnerabilityID;severity=$v.Severity;reportedFixedVersion=$v.FixedVersion})
    }
  }
  $family=$null;$osVersion=$null
  if ($Data.Metadata.OS.Family -cin $knownTypes) {$family=$Data.Metadata.OS.Family}
  if ($Data.Metadata.OS.Name -is [string] -and $Data.Metadata.OS.Name -cmatch '^[0-9][0-9.\-]{0,31}$') {$osVersion=$Data.Metadata.OS.Name}
  return [ordered]@{schema=$Schema;identity=$Proof;osFamily=$family;osVersion=$osVersion;
    reportedOSFindings=$rows.ToArray();unknownOrOtherRawRecords=$unknown;notRiskAcceptance=$true}
}

# Diagnostic only. Distinguish why original OS projection withheld a row, using
# the same already parsed report and exact maintained public MySQL fixture proof.
# No report targets, paths, descriptions, URLs, raw bodies or risk acceptance.
function Get-MysqlSafeMetadataName($Value) {
  if ($Value -isnot [string] -or $Value.Length -gt 180) {return $null}
  if ($Value -cmatch '^[A-Za-z0-9][A-Za-z0-9+_.\-]{0,127}$' -or
      $Value -cmatch '^[A-Za-z0-9][A-Za-z0-9_.\-]*\.[A-Za-z0-9_.\-]+:[A-Za-z0-9][A-Za-z0-9+_.\-]*$' -or
      $Value -cmatch '^@[a-z0-9][a-z0-9_.\-]*/[a-z0-9][a-z0-9_.\-]*$' -or
      $Value -cmatch '^(?:github\.com|gitlab\.com|golang\.org|google\.golang\.org|go\.uber\.org|gopkg\.in|k8s\.io|sigs\.k8s\.io|go\.opentelemetry\.io|go\.etcd\.io|go\.yaml\.in)/[A-Za-z0-9_.\-]+(?:/[A-Za-z0-9_.\-]+)*$') {
    if ($Value -cmatch '(?:^|/)\.{1,2}(?:/|$)') {return $null}
    return $Value
  }
  return $null
}

function Get-MysqlSafeMetadataVersion($Value) {
  if ($Value -is [string] -and $Value -cmatch '^[vVrR]?[0-9][A-Za-z0-9.+:~_\-]{0,127}$') {return $Value}
  return $null
}

function Get-MysqlSafeMetadataAdvisory($Value) {
  if ($Value -is [string] -and $Value -cmatch '^(?:CVE-[0-9]{4}-[0-9]{4,12}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|(?:GO|PYSEC|RUSTSEC|DSA|DLA|ELSA|RHSA|RLSA|USN|ALAS|ALSA|OSV)-[0-9]{2,8}[-:][0-9]{1,12}(?:-[0-9]{1,8})?)$') {return $Value}
  return $null
}

function Get-MysqlSafeMetadataPurl($Value) {
  # Only a package URL's identity core, never qualifiers, subpaths or a URL.
  if ($Value -isnot [string] -or $Value.Length -gt 1024 -or
      $Value -cnotmatch '^(pkg:(?:rpm|deb|apk|maven|npm|pypi|golang|cargo|gem|nuget|conan|composer|generic)/([A-Za-z0-9_.+\-]+(?:/[A-Za-z0-9_.+\-]+)*|%40[a-z0-9_.\-]+/[a-z0-9_.\-]+)@(?:[A-Za-z0-9][A-Za-z0-9.+:~_\-]{0,127}))(?:[?#].*)?$') {return $null}
  $core=$Matches[1];$coordinate=$Matches[2]
  if ($core.Length -gt 384 -or $coordinate -cmatch '(?:^|/)\.{1,2}(?:/|$)' -or
      ($core -clike 'pkg:generic/*' -and $coordinate.Contains('/')) -or
      ($core -clike 'pkg:golang/*' -and $coordinate -cnotmatch '^(?:github\.com|gitlab\.com|golang\.org|google\.golang\.org|go\.uber\.org|gopkg\.in|k8s\.io|sigs\.k8s\.io|go\.opentelemetry\.io|go\.etcd\.io|go\.yaml\.in)/')) {return $null}
  return $core
}

function Get-MaintainedMysqlRawPublicMetadata($Proof,$Data,$OriginalProjection) {
  $oldTypes=@('alpine','oracle','oraclelinux','redhat','rhel','debian','ubuntu','centos','amazon','photon','rocky','alma','apk','rpm','deb')
  $knownClasses=@('os-pkgs','lang-pkgs','config','secret','license')
  $knownTypes=$oldTypes+@('mysql','redis','binary','generic','jar','pom','gradle','sbt','npm','node-pkg','yarn','pnpm','gomod','gobinary','pip','pipenv','poetry','python-pkg','uv','conda','cargo','rustbinary','gem','gemspec','bundler','composer','nuget','dotnet-deps','dotnet-core','conan','cocoapods','swift','dart','julia','erlang','hex','mix','os','library','almalinux','windows','wolfi','mariner','azurelinux','suse','opensuse','freebsd')
  $oldVersionPattern='^[0-9][0-9A-Za-z.+:~_\-]{0,127}$'
  $oldFixedPattern='^(?:[0-9][0-9A-Za-z.+:~_\-]{0,127})(?:, ?[0-9][0-9A-Za-z.+:~_\-]{0,127}){0,5}$'
  $safeFixedPattern='^(?:[vV]?[0-9][A-Za-z0-9.+:~_\-]{0,127})(?:, ?[vV]?[0-9][A-Za-z0-9.+:~_\-]{0,127}){0,5}$'
  $categories=@('non-os-class','unrecognized-os-type','os-package-name-shape','os-installed-version-shape','os-advisory-id-shape',
    'severity-shape','os-fixed-version-shape','inventory-no-exact-match','inventory-multiple-exact-matches','inventory-inspection-bounded')
  $reasonCounts=[ordered]@{}
  foreach($c in $categories){$reasonCounts[$c]=0}
  $rows=[Collections.Generic.List[object]]::new()
  $groups=[Collections.Generic.List[object]]::new()
  $raw=0;$resultIndex=-1;$omittedGroups=0
  foreach($result in @($Data.Results)){
    $resultIndex++
    if($null -eq $result){continue}
    $class=if($result.Class -is [string] -and $result.Class -cmatch '^[a-z][a-z0-9-]{0,31}$'){$result.Class}else{'other'}
    $type=if($result.Type -is [string] -and $result.Type -cmatch '^[a-z][a-z0-9-]{0,31}$'){$result.Type}else{'other'}
    $packages=@($result.Packages | Where-Object { $null -ne $_ })
    $resultRaw=0
    foreach($v in @($result.Vulnerabilities)){
      if($null -eq $v){continue}
      $raw++;$resultRaw++
      if($rows.Count -ge 512){continue}
      $reasons=[Collections.Generic.List[string]]::new()
      if($result.Class -cne 'os-pkgs'){$reasons.Add('non-os-class')}
      if($result.Type -cnotin $oldTypes){$reasons.Add('unrecognized-os-type')}
      if($v.PkgName -isnot [string] -or $v.PkgName -cnotmatch '^[A-Za-z0-9][A-Za-z0-9+_.\-]{0,127}$'){$reasons.Add('os-package-name-shape')}
      if($v.InstalledVersion -isnot [string] -or $v.InstalledVersion -cnotmatch $oldVersionPattern){$reasons.Add('os-installed-version-shape')}
      if($v.VulnerabilityID -isnot [string] -or $v.VulnerabilityID -cnotmatch '^(?:CVE-[0-9]{4}-[0-9]{4,12}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})$'){$reasons.Add('os-advisory-id-shape')}
      $severity=if($v.Severity -cin @('UNKNOWN','LOW','MEDIUM','HIGH','CRITICAL')){$v.Severity}else{$null}
      if($null -eq $severity){$reasons.Add('severity-shape')}
      if($null -ne $v.FixedVersion -and $v.FixedVersion -cne '' -and ($v.FixedVersion -isnot [string] -or $v.FixedVersion -cnotmatch $oldFixedPattern)){$reasons.Add('os-fixed-version-shape')}
      $nameMatches=[Collections.Generic.List[object]]::new()
      $exactMatches=[Collections.Generic.List[object]]::new()
      $inventoryBounded=($packages.Count -gt 4096)
      foreach($pkg in @($packages | Select-Object -First 4096)){
        if($v.PkgName -isnot [string] -or $pkg.Name -isnot [string] -or $pkg.Name -cne $v.PkgName -or $pkg.Version -isnot [string]){continue}
        $nameMatches.Add($pkg)
        $versions=@($pkg.Version)
        if($pkg.Release -is [string] -and $pkg.Release){$versions+=($pkg.Version+'-'+$pkg.Release)}
        if($null -ne $pkg.Epoch -and [string]$pkg.Epoch -cmatch '^[0-9]{1,8}$'){$versions+=@($versions | ForEach-Object {([string]$pkg.Epoch)+':'+$_})}
        if($v.InstalledVersion -cin $versions){$exactMatches.Add($pkg)}
      }
      if($inventoryBounded){$reasons.Add('inventory-inspection-bounded')}
      elseif($exactMatches.Count -eq 0){$reasons.Add('inventory-no-exact-match')}
      elseif($exactMatches.Count -gt 1){$reasons.Add('inventory-multiple-exact-matches')}
      foreach($reason in $reasons){$reasonCounts[$reason]++}
      $pkg=if($exactMatches.Count -eq 1 -and !$inventoryBounded){$exactMatches[0]}elseif($nameMatches.Count -eq 1 -and !$inventoryBounded){$nameMatches[0]}else{$null}
      $pkgVersion=Get-MysqlSafeMetadataVersion $pkg.Version
      $pkgRelease=Get-MysqlSafeMetadataVersion $pkg.Release
      $pkgEpoch=if($null -ne $pkg.Epoch -and [string]$pkg.Epoch -cmatch '^[0-9]{1,8}$'){[string]$pkg.Epoch}else{$null}
      $srcEpoch=if($null -ne $pkg.SrcEpoch -and [string]$pkg.SrcEpoch -cmatch '^[0-9]{1,8}$'){[string]$pkg.SrcEpoch}else{$null}
      $canonical=$pkgVersion
      if($canonical -and $pkgRelease){$canonical+='-'+$pkgRelease}
      if($canonical -and $null -ne $pkgEpoch){$canonical=$pkgEpoch+':'+$canonical}
      $fixedState='unprojectable';$reportedFixed=$null
      if($null -eq $v.FixedVersion -or ($v.FixedVersion -is [string] -and $v.FixedVersion -ceq '')){$fixedState='empty'}
      elseif($v.FixedVersion -is [string] -and $v.FixedVersion.Length -le 384 -and $v.FixedVersion -cmatch $safeFixedPattern){$fixedState='reported';$reportedFixed=$v.FixedVersion}
      $purl=Get-MysqlSafeMetadataPurl $v.PkgIdentifier.PURL
      if(!$purl -and $pkg){$purl=Get-MysqlSafeMetadataPurl $pkg.Identifier.PURL}
      $status=if($v.Status -cin @('unknown','not_affected','affected','fixed','under_investigation','will_not_fix','fix_deferred','end_of_life')){$v.Status}else{$null}
      $sourceID=if($v.DataSource.ID -cin @('nvd','oracle-oval','oracle','oraclelinux','mysql','github','ghsa','osv','redhat','redhat-oval','alpine','debian','ubuntu','amazon','rocky','alma','almalinux','wolfi','mariner','azurelinux','suse','opensuse','go','python','npm','rustsec','maven')){$v.DataSource.ID}else{$null}
      $arch=if($pkg.Arch -cin @('x86_64','aarch64','amd64','arm64','i686','i386','noarch','all','armhf','armv7','ppc64le','s390x','riscv64')){$pkg.Arch}else{$null}
      $rows.Add([ordered]@{resultIndex=$resultIndex;recordIndex=$raw-1;class=$class;type=$type;
        package=(Get-MysqlSafeMetadataName $v.PkgName);installedVersion=(Get-MysqlSafeMetadataVersion $v.InstalledVersion);
        advisoryID=(Get-MysqlSafeMetadataAdvisory $v.VulnerabilityID);severity=$severity;reportedFixedVersion=$reportedFixed;
        reportedFixedVersionState=$fixedState;reportedStatus=$status;advisorySourceID=$sourceID;packagePurlCore=$purl;
        inventoryNameMatches=$nameMatches.Count;inventoryExactVersionMatches=$exactMatches.Count;inventoryVersionEpochRelease=$canonical;
        inventorySourceName=(Get-MysqlSafeMetadataName $pkg.SrcName);inventorySourceVersion=(Get-MysqlSafeMetadataVersion $pkg.SrcVersion);
        inventorySourceRelease=(Get-MysqlSafeMetadataVersion $pkg.SrcRelease);inventorySourceEpoch=$srcEpoch;inventoryArch=$arch;
        originalOsProjectionPredicateFailures=$reasons.ToArray()})
    }
    if($groups.Count -lt 64){$groups.Add([ordered]@{resultIndex=$resultIndex;class=$class;type=$type;knownScannerClass=($class -cin $knownClasses);knownScannerType=($type -cin $knownTypes);packageInventoryRecords=$packages.Count;rawVulnerabilityRecords=$resultRaw})}else{$omittedGroups++}
  }
  return [ordered]@{summary=[ordered]@{schema='campuseats-maintained-mysql-public-raw-metadata-v1';identity=$Proof;
    projectionAvailable=$true;rawVulnerabilityRecords=$raw;projectedRecords=$rows.Count;omittedRecords=($raw-$rows.Count);
    groups=$groups.ToArray();omittedResultGroups=$omittedGroups;predicateFailureCountsOverProjectedRecords=$reasonCounts;
    originalReportedOSCount=@($OriginalProjection.reportedOSFindings).Count;originalUnknownCount=$OriginalProjection.unknownOrOtherRawRecords;
    originalRawPartitionMatches=($raw -eq (@($OriginalProjection.reportedOSFindings).Count+$OriginalProjection.unknownOrOtherRawRecords));
    originalGateUnchanged=$true;notRiskAcceptance=$true};rows=$rows.ToArray()}
}
