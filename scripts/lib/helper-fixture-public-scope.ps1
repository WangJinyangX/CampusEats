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
  return Get-DBFixtureOSPublicFindings $Proof $Data 'campuseats-maintained-db-helper-public-os-findings-v1'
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
