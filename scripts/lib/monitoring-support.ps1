# Dedicated public optional-monitoring support lane, separate from the core release publisher.
# Dot-source defines functions only. No actual network or Docker operation until loader invocation.
function Assert-SupportManifest {
  param([Parameter(Mandatory)]$Manifest)
  $m = $Manifest
  if ($m.schema -cne 'campuseats-maintained-prometheus-support/v1' -or
      $m.enabled -isnot [bool] -or !$m.enabled -or $m.repository -cne 'WangJinyangX/CampusEats' -or
      [string]$m.releaseTag -cne 'monitoring-support-prometheus-3.13.7-r1') {
    throw 'Maintained monitoring support manifest is disabled or not the approved same-repository support release.'
  }
  foreach ($v in @($m.source.campusInputCommit, $m.source.upstreamPrometheusCommit, $m.source.officialMaintenanceCommit)) {
    if ([string]$v -cnotmatch '^[a-f0-9]{40}$') { throw 'Actual public source provenance is required.' }
  }
  if ($m.source.supportReleaseCommit -cne '38f2755d07fb483dca90d0cc96658d5253dd21e0' -or $m.source.supportReleaseId -ne 506447294) { throw 'Exact official source-only support release commit and ID are required.' }
  if ($m.source.sourceFirstPublicReadbackVerified -isnot [bool] -or !$m.source.sourceFirstPublicReadbackVerified -or !@($m.source.assets).Count) {
    throw 'Source-first public companion evidence is required.'
  }
  $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
  foreach ($s in $m.source.assets) {
    if ([string]$s.name -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,159}$' -or
        $s.bytes -isnot [long] -or $s.bytes -le 0 -or [string]$s.sha256 -cnotmatch '^[a-f0-9]{64}$' -or !$names.Add([string]$s.name)) {
      throw 'Exact distinct public source asset pins are required.'
    }
  }
  $a = $m.archive; $i = $m.image
  if ([string]$a.assetName -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,155}\.tar$' -or
      $a.bytes -isnot [long] -or $a.bytes -le 0 -or $a.bytes -gt 640MB -or
      [string]$a.sha256 -cnotmatch '^[a-f0-9]{64}$' -or $a.assetName -cin $names -or
      $a.format -cnotin @('docker-save-oci', 'docker-save-legacy') -or
      [string]$a.archiveTag -cne 'campuseats-prometheus-monitoring-maintained:3.13.7-r1') {
    throw 'Exact single expected native release archive pins are required.'
  }
  if ($i.os -cne 'linux' -or $i.architecture -cne 'amd64' -or
      [string]$i.engineId -cnotmatch '^sha256:[a-f0-9]{64}$' -or
      [string]$i.configDigest -cnotmatch '^sha256:[a-f0-9]{64}$' -or
      @($i.diffIds).Count -lt 3 -or @($i.diffIds).Count -gt 100 -or
      @($i.diffIds | Where-Object { [string]$_ -cnotmatch '^sha256:[a-f0-9]{64}$' }).Count) {
    throw 'Exact candidate config and ordered layer identities are required.'
  }
  if ($a.format -ceq 'docker-save-oci') {
    if ([string]$i.rootDigest -cnotmatch '^sha256:[a-f0-9]{64}$' -or
        [string]$i.platformManifestDigest -cnotmatch '^sha256:[a-f0-9]{64}$' -or
        $i.engineId -cnotin @($i.configDigest, $i.rootDigest, $i.platformManifestDigest)) {
      throw 'Actual native OCI save root and selected manifest identities are required.'
    }
  } elseif ($null -ne $i.rootDigest -or $null -ne $i.platformManifestDigest -or $i.engineId -cne $i.configDigest) {
    throw 'A legacy Docker save must not invent OCI manifest identities.'
  }
}

function Get-SupportAssetUri {
  param([Parameter(Mandatory)]$Manifest)
  Assert-SupportManifest $Manifest
  return [uri]('https://github.com/WangJinyangX/CampusEats/releases/download/' + $Manifest.releaseTag + '/' + $Manifest.archive.assetName)
}

function Assert-SupportRedirectUri {
  param([Parameter(Mandatory)][uri]$Uri)
  if (!$Uri.IsAbsoluteUri -or $Uri.Scheme -cne 'https' -or !$Uri.IsDefaultPort -or $Uri.UserInfo -or $Uri.Fragment -or
      $Uri.Host -cnotin @('release-assets.githubusercontent.com', 'objects.githubusercontent.com', 'github-releases.githubusercontent.com')) {
    throw 'Unexpected public GitHub release asset redirect.'
  }
}

function Receive-SupportArchive {
  param([Parameter(Mandatory)]$Manifest, [Parameter(Mandatory)][string]$Path)
  Assert-SupportManifest $Manifest
  Assert-NoSecurePathLinks -Path $Path
  if (Test-Path -LiteralPath $Path) { return } # verified cache is checked before any load
  $partial = Join-Path (Split-Path $Path -Parent) ('download-' + [guid]::NewGuid().ToString('N') + '.partial')
  # Only anonymous official same-repository release asset transport. Never consult a token, credential helper or signed URL log.
  $handler = [Net.Http.HttpClientHandler]::new()
  $handler.AllowAutoRedirect = $false
  $handler.UseCookies = $false
  $handler.UseDefaultCredentials = $false
  $client = [Net.Http.HttpClient]::new($handler)
  $client.DefaultRequestHeaders.UserAgent.ParseAdd('CampusEats-monitoring-support/1.0')
  $deadline = [Threading.CancellationTokenSource]::new([TimeSpan]::FromMinutes(15))
  $client.Timeout = [Threading.Timeout]::InfiniteTimeSpan
  $uri = Get-SupportAssetUri $Manifest
  $response = $null
  $output = $null
  try {
    for ($hop = 0; $hop -le 3; $hop++) {
      $response = $client.GetAsync($uri, [Net.Http.HttpCompletionOption]::ResponseHeadersRead, $deadline.Token).GetAwaiter().GetResult()
      if ([int]$response.StatusCode -in @(301,302,303,307,308)) {
        if ($hop -eq 3 -or !$response.Headers.Location) { throw 'Release redirect limit or missing location.' }
        $next = $response.Headers.Location
        Assert-SupportRedirectUri $next
        $response.Dispose(); $response = $null; $uri = $next
        continue
      }
      break
    }
    if (!$response -or [int]$response.StatusCode -ne 200) { throw 'Public release asset is unavailable.' }
    if ($response.Content.Headers.ContentLength -and $response.Content.Headers.ContentLength -ne $Manifest.archive.bytes) { throw 'Release asset length differs from the pinned size.' }
    $output = [IO.File]::Open($partial, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    $output.Dispose(); $output = $null
    Set-SecurePathPermissions -Path $partial
    Assert-NoSecurePathLinks -Path $partial
    $output = [IO.File]::Open($partial, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    if ($output.Length -ne 0) { throw 'Fresh partial file was changed.' }
    $src = $response.Content.ReadAsStreamAsync($deadline.Token).GetAwaiter().GetResult()
    $hash = [Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA256)
    try {
      $buffer = [byte[]]::new(1MB); $total = 0L
      while (($n = $src.ReadAsync($buffer, 0, $buffer.Length, $deadline.Token).GetAwaiter().GetResult()) -gt 0) {
        $total += $n
        if ($total -gt $Manifest.archive.bytes) { throw 'Release asset exceeds its pinned size.' }
        $hash.AppendData($buffer, 0, $n); $output.Write($buffer, 0, $n)
      }
      if ($total -ne $Manifest.archive.bytes -or [Convert]::ToHexString($hash.GetHashAndReset()).ToLowerInvariant() -cne $Manifest.archive.sha256) {
        throw 'Release asset size or SHA256 differs from the trusted pin.'
      }
      $output.Flush($true)
    } finally { $hash.Dispose(); $src.Dispose() }
    $output.Dispose(); $output = $null
    Assert-NoSecurePathLinks -Path $partial
    Assert-NoSecurePathLinks -Path $Path
    [IO.File]::Move($partial, $Path, $false)
  } catch {
    # Fixed category only: do not expose CDN redirect/query, response bodies or credentials.
    throw 'Public monitoring support asset transfer failed. Partial file is not a usable archive.'
  } finally {
    if ($output) { $output.Dispose() }
    if ($response) { $response.Dispose() }
    $deadline.Dispose(); $client.Dispose(); $handler.Dispose()
  }
}

function Read-SupportArchiveMetadata {
  param([Parameter(Mandatory)][IO.Stream]$Stream, [Parameter(Mandatory)]$Manifest)
  Assert-SupportManifest $Manifest; $i = $Manifest.image
  $Stream.Position = 0
  $reader = [System.Formats.Tar.TarReader]::new($Stream, $true)
  $paths = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
  $regular = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
  $meta = [Collections.Generic.Dictionary[string,byte[]]]::new([StringComparer]::Ordinal)
  $configHex = $i.configDigest.Substring(7)
  $wanted = @('manifest.json','index.json','oci-layout','repositories',('blobs/sha256/' + $configHex),($configHex + '.json'))
  if ($i.rootDigest) { $wanted += 'blobs/sha256/' + $i.rootDigest.Substring(7) }
  if ($i.platformManifestDigest) { $wanted += 'blobs/sha256/' + $i.platformManifestDigest.Substring(7) }
  try {
    while ($null -ne ($entry = $reader.GetNextEntry($false))) {
      $name = $entry.Name
      if ($name -match '(^/|\\|(^|/)\.\.?(/|$))' -or !$paths.Add($name) -or $paths.Count -gt 4096) { throw 'Unsafe or duplicate image archive path.' }
      if ($entry.EntryType -eq [System.Formats.Tar.TarEntryType]::Directory) { continue }
      if ($entry.EntryType -notin @([System.Formats.Tar.TarEntryType]::RegularFile,[System.Formats.Tar.TarEntryType]::V7RegularFile)) { throw 'Unsupported outer image archive member type.' }
      [void]$regular.Add($name)
      if ($name -cin $wanted) {
        if ($entry.Length -le 0 -or $entry.Length -gt 1MB) { throw 'Native save metadata exceeds its bound.' }
        $ms = [IO.MemoryStream]::new()
        try { $entry.DataStream.CopyTo($ms); $meta.Add($name,$ms.ToArray()) } finally { $ms.Dispose() }
      }
    }
  } finally { $reader.Dispose() }
  $decode = {param($Path)
    if (!$meta.ContainsKey($Path)) { throw 'Required native save metadata is missing.' }
    [Text.UTF8Encoding]::new($false,$true).GetString($meta[$Path]) | ConvertFrom-Json -Depth 50 -ErrorAction Stop
  }
  $checkDigest = {param($Path,$Expected)
    if (!$meta.ContainsKey($Path) -or ('sha256:' + [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($meta[$Path])).ToLowerInvariant()) -cne $Expected) { throw 'Native save metadata digest differs from the pinned identity.' }
  }
  $legacy = @(& $decode 'manifest.json')
  if ($legacy.Count -ne 1 -or @($legacy[0].RepoTags).Count -ne 1 -or (([string]$legacy[0].RepoTags[0]) -creplace '^docker.io/library/','') -cne $Manifest.archive.archiveTag -or @($legacy[0].Layers).Count -ne @($i.diffIds).Count) {
    throw 'Native save contains unexpected image/tag or layer mappings.'
  }
  $configPath = [string]$legacy[0].Config
  if ($configPath -cnotin @(('blobs/sha256/' + $configHex),($configHex + '.json'))) { throw 'Native save config path differs from its pinned digest.' }
  & $checkDigest $configPath $i.configDigest
  $config = & $decode $configPath
  if ($config.os -cne 'linux' -or $config.architecture -cne 'amd64' -or $config.rootfs.type -cne 'layers' -or (@($config.rootfs.diff_ids) -join ',') -cne (@($i.diffIds) -join ',')) {
    throw 'Saved Linux/amd64 config differs from the pinned ordered layers.'
  }
  Assert-SupportRuntimeConfig $config.config $Manifest
  foreach ($layer in $legacy[0].Layers) { if (!$regular.Contains([string]$layer)) { throw 'Native save regular layer is absent.' } }
  if ($meta.ContainsKey('repositories')) {
    $repo = & $decode 'repositories'
    $expectedName,$expectedTag = $Manifest.archive.archiveTag.Split(':',2)
    if (@($repo.PSObject.Properties.Name).Count -ne 1 -or @($repo.PSObject.Properties.Name)[0] -cne $expectedName -or @($repo.$expectedName.PSObject.Properties.Name).Count -ne 1 -or @($repo.$expectedName.PSObject.Properties.Name)[0] -cne $expectedTag) {
      throw 'Legacy save has unexpected tag mappings.'
    }
  }
  if ($Manifest.archive.format -ceq 'docker-save-oci') {
    $idx = & $decode 'index.json'; $layout = & $decode 'oci-layout'
    if ($layout.imageLayoutVersion -cne '1.0.0' -or $idx.schemaVersion -ne 2 -or @($idx.manifests).Count -ne 1 -or $idx.manifests[0].digest -cne $i.rootDigest) { throw 'OCI save root identity differs.' }
    $ref = [string]$idx.manifests[0].annotations.'io.containerd.image.name'
    $ref = $ref -creplace '^docker.io/library/',''
    $shortTag = [string]$idx.manifests[0].annotations.'org.opencontainers.image.ref.name'
    if ($ref -cne $Manifest.archive.archiveTag -and (!$ref -and $shortTag -cne $Manifest.archive.archiveTag.Split(':',2)[1])) { throw 'OCI save is not bound to the expected support tag.' }
    if ($ref -and $ref -cne $Manifest.archive.archiveTag) { throw 'Unexpected OCI image reference.' }
    $rootPath = 'blobs/sha256/' + $i.rootDigest.Substring(7)
    $leafPath = 'blobs/sha256/' + $i.platformManifestDigest.Substring(7)
    & $checkDigest $rootPath $i.rootDigest; & $checkDigest $leafPath $i.platformManifestDigest
    $root = & $decode $rootPath
    if ($root.schemaVersion -ne 2 -or $idx.manifests[0].size -ne $meta[$rootPath].Length) { throw 'OCI root descriptor differs.' }
    if ($i.rootDigest -cne $i.platformManifestDigest) {
      $selected = @($root.manifests | Where-Object { $_.platform.os -ceq 'linux' -and $_.platform.architecture -ceq 'amd64' })
      if ($selected.Count -ne 1 -or $selected[0].digest -cne $i.platformManifestDigest -or $selected[0].size -ne $meta[$leafPath].Length) { throw 'OCI selected platform differs.' }
    }
    $leaf = & $decode $leafPath
    if ($leaf.schemaVersion -ne 2 -or $leaf.config.digest -cne $i.configDigest -or $leaf.config.size -ne $meta[$configPath].Length -or @($leaf.layers).Count -ne @($i.diffIds).Count) { throw 'OCI selected config/layer inventory differs.' }
    $layerPaths = @($leaf.layers | ForEach-Object { if ([string]$_.digest -cnotmatch '^sha256:[a-f0-9]{64}$') { throw 'Invalid OCI layer digest.' }; 'blobs/sha256/' + $_.digest.Substring(7) })
    if (($layerPaths -join ',') -cne (@($legacy[0].Layers) -join ',')) { throw 'OCI and compatibility layer mappings differ.' }
  } elseif ($meta.ContainsKey('index.json') -or $meta.ContainsKey('oci-layout')) {
    throw 'Archive was described as legacy but carries OCI layout metadata.'
  }
}

function Assert-SupportRuntimeConfig {
  param([Parameter(Mandatory)]$Config, [Parameter(Mandatory)]$Manifest)
  if ($Config.User -cne 'nobody' -or $Config.WorkingDir -cne '/prometheus' -or
      (@($Config.Entrypoint) -join ',') -cne '/bin/prometheus' -or
      (@($Config.Cmd) -join ',') -cne '--config.file=/etc/prometheus/prometheus.yml,--storage.tsdb.path=/prometheus' -or
      (@($Config.ExposedPorts.PSObject.Properties.Name) -join ',') -cne '9090/tcp' -or
      (@($Config.Volumes.PSObject.Properties.Name) -join ',') -cne '/prometheus' -or
      $Config.Labels.'io.campuseats.monitoring.role' -cne 'optional-maintained-prometheus' -or
      $Config.Labels.'io.campuseats.monitoring.official-tracing-commit' -cne $Manifest.source.officialMaintenanceCommit) {
    throw 'Image runtime contract or maintained source attribution differs.'
  }
}

function Assert-SupportLoadedProjection {
  param([Parameter(Mandatory)]$Actual,[Parameter(Mandatory)]$Manifest)
  $i = $Manifest.image
  if ($Actual.Id -cnotin @($i.engineId,$i.configDigest,$i.rootDigest,$i.platformManifestDigest) -or
      [string]$Actual.Id -cnotmatch '^sha256:[a-f0-9]{64}$' -or $Actual.Os -cne 'linux' -or $Actual.Architecture -cne 'amd64' -or
      $Actual.RootFS.Type -cne 'layers' -or (@($Actual.RootFS.Layers) -join ',') -cne (@($i.diffIds) -join ',')) {
    throw 'Local loaded image differs from the verified native save identity.'
  }
  Assert-SupportRuntimeConfig $Actual.Config $Manifest
  return [string]$Actual.Id
}

function Find-SupportLocalImage {
  param([Parameter(Mandatory)][string]$Reference,[Parameter(Mandatory)]$Manifest)
  # Fixed public metadata projection only; no full inspect/config environment output.
  $PSNativeCommandUseErrorActionPreference = $false
  $fmt = '{{json .Id}}|{{json .Os}}|{{json .Architecture}}|{{json .RootFS.Type}}|{{json .RootFS.Layers}}|{{json .Config.User}}|{{json .Config.WorkingDir}}|{{json .Config.Entrypoint}}|{{json .Config.Cmd}}|{{json .Config.ExposedPorts}}|{{json .Config.Volumes}}|{{json (index .Config.Labels "io.campuseats.monitoring.role")}}|{{json (index .Config.Labels "io.campuseats.monitoring.official-tracing-commit")}}'
  $raw = (& docker image inspect --format $fmt $Reference 2>&1) -join "`n"
  if ($LASTEXITCODE -ne 0) {
    if ($raw -match '(?i)no such (image|object)') { return $null }
    throw 'Cannot establish current local image identity.'
  }
  $v = @($raw.Split('|') | ForEach-Object { ,($_ | ConvertFrom-Json -Depth 20 -ErrorAction Stop) })
  if ($v.Count -ne 13) { throw 'Unexpected local image identity projection.' }
  $actual = [pscustomobject]@{Id=$v[0];Os=$v[1];Architecture=$v[2];RootFS=[pscustomobject]@{Type=$v[3];Layers=$v[4]};Config=[pscustomobject]@{
    User=$v[5];WorkingDir=$v[6];Entrypoint=$v[7];Cmd=$v[8];ExposedPorts=$v[9];Volumes=$v[10];Labels=[pscustomobject]@{'io.campuseats.monitoring.role'=$v[11];'io.campuseats.monitoring.official-tracing-commit'=$v[12]}}}
  return Assert-SupportLoadedProjection $actual $Manifest
}
