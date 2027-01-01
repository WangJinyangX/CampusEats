# Install the exact explicit non-Latest public optional-monitoring support asset.
# No dependency on the core release workflow, registry credentials, or Docker pull.
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
. (Join-Path $PSScriptRoot 'secure-files.ps1')
. (Join-Path $PSScriptRoot 'lib/monitoring-support.ps1')
$manifestPath = Join-Path $root 'deploy/production/monitoring/maintained-prometheus-support.json'
Assert-NoSecurePathLinks -Path $manifestPath
$manifestBytes = [IO.File]::ReadAllBytes($manifestPath)
if ($manifestBytes.Length -gt 128KB) { throw 'Trusted support manifest is oversized.' }
$manifestSha256 = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($manifestBytes)).ToLowerInvariant()
$manifest = [Text.UTF8Encoding]::new($false,$true).GetString($manifestBytes) | ConvertFrom-Json -Depth 50 -ErrorAction Stop
Assert-SupportManifest $manifest # disabled template stops before any download / local Docker operation
$alias = 'campuseats-prometheus-monitoring-maintained:verified-' + $manifest.image.configDigest.Substring(7)
# Preflight both tags before allowing docker load/tag: never replace a different image.
$aliasId = Find-SupportLocalImage $alias $manifest
$archiveId = Find-SupportLocalImage $manifest.archive.archiveTag $manifest
$cache = New-SecureDirectory -Path (Join-Path $root '.local/monitoring-support')
$path = Join-Path $cache ($manifest.archive.sha256 + '.tar')
Receive-SupportArchive $manifest $path
Assert-NoSecurePathLinks -Path $path
$archive = [IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
try {
  if ($archive.Length -ne $manifest.archive.bytes -or [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($archive)).ToLowerInvariant() -cne $manifest.archive.sha256) { throw 'Cached archive differs from its pinned size or SHA256.' }
  Read-SupportArchiveMetadata $archive $manifest
  # Recheck native tags after download; only exact recognized image identities may already exist.
  $aliasId = Find-SupportLocalImage $alias $manifest
  $archiveId = Find-SupportLocalImage $manifest.archive.archiveTag $manifest
  $PSNativeCommandUseErrorActionPreference = $false
  if (!$archiveId -and !$aliasId) {
    $null = & docker image load --input $path 2>&1
    if ($LASTEXITCODE -ne 0) { throw 'Verified monitoring archive could not be loaded.' }
    $archiveId = Find-SupportLocalImage $manifest.archive.archiveTag $manifest
    if (!$archiveId) { throw 'Loaded image lacks its expected saved tag.' }
  }
  $id = if ($archiveId) { $archiveId } else { $aliasId }
  if ($aliasId -and $aliasId -cne $id) { throw 'Verified local support alias conflicts with the loaded image.' }
  if (!$aliasId) {
    $aliasId = Find-SupportLocalImage $alias $manifest
    if (!$aliasId) {
      $null = & docker image tag $id $alias 2>&1
      if ($LASTEXITCODE -ne 0) { throw 'Cannot assign the dedicated verified local support tag.' }
      $aliasId = Find-SupportLocalImage $alias $manifest
    }
  }
  if ($aliasId -cne $id) { throw 'Local support alias did not resolve to the verified image.' }
  return [pscustomobject]@{ImageId=$id;LocalTag=$alias;ConfigDigest=$manifest.image.configDigest;ManifestSha256=$manifestSha256;ArchiveSha256=$manifest.archive.sha256}
} finally { $archive.Dispose() }
