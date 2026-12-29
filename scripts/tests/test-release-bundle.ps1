$ErrorActionPreference = 'Stop'
$scriptsDir = Split-Path $PSScriptRoot -Parent
. (Join-Path $scriptsDir 'operations-support.ps1')
. (Join-Path $scriptsDir 'release-bundle.ps1')
. (Join-Path $PSScriptRoot 'oci-image-fixture.ps1')
$root = Split-Path $scriptsDir -Parent
$fixture = New-SecureDirectory -Path (Join-Path $root ('.local/release-bundle-test-' + [guid]::NewGuid().ToString('N')))
try {
New-SecureDirectory -Path (Join-Path $fixture 'security') | Out-Null
$sha = 'a' * 40
& {
  $runInfo = @{path = '.github/workflows/verify.yml'; head_sha = $sha; run_attempt = 1; status = 'completed'; conclusion = 'success'; repository = @{full_name = 'WangJinyangX/CampusEats'}; event = 'push'; head_branch = 'master'}
  function Invoke-RestMethod { param($Uri, $Headers, $TimeoutSec) return $runInfo }
  Confirm-ReleaseWorkflow -SourceSha $sha -RunId '123' -RunAttempt 1
  $runInfo.path = '.github/workflows/security.yml'
  try {
    Confirm-ReleaseWorkflow -SourceSha $sha -RunId '123' -RunAttempt 1
    throw 'Unrelated successful push workflow was accepted.'
  } catch {
    if ($_.Exception.Message -notlike 'Only the matching successful*') { throw }
  }
}

$run = '12345'
$images = @(New-ReleaseOciFixture -Path (Join-Path $fixture 'application-images.tar') -SourceSha $sha)
Write-OperationsJson -Path (Join-Path $fixture 'security/summary.json') -Value @($images | ForEach-Object { @{service = $_.service; status = 'passed'; imageId = $_.sourceRuntimeId } })
[IO.File]::WriteAllText((Join-Path $fixture 'security/server-runtime-sbom.cdx.json'), '{}')
$files = @(Get-ChildItem -LiteralPath $fixture -File -Recurse | ForEach-Object { @{path = [IO.Path]::GetRelativePath($fixture, $_.FullName).Replace('\', '/'); bytes = $_.Length; sha256 = (Get-FileHash -LiteralPath $_.FullName).Hash } })
$manifest = @{schemaVersion = 2; imageIdentityFormat = 'oci-uncompressed-v1'; repository = 'WangJinyangX/CampusEats'; sourceSha = $sha; runId = $run; runAttempt = 1; platform = 'linux/amd64'; archive = 'application-images.tar'; images = $images; files = $files; migrationHashFormat = 'utf8-lf-v1'; migrations = @(@{name = 'V1__fixture.sql'; version = 1; sha256 = ('b' * 64) }) }
$path = Join-Path $fixture 'release-manifest.json'
Write-OperationsJson -Path $path -Value $manifest
$hash = (Get-FileHash -LiteralPath $path).Hash
[void](Read-VerifiedReleaseBundle -Directory $fixture -ExpectedSourceSha $sha -ExpectedRunId $run -ExpectedManifestSha256 $hash)
foreach ($field in @('configDigest', 'platformManifestDigest', 'layerDigests', 'diffIds', 'sourceRuntimeId')) {
  $saved = $images[0].$field
  $images[0].$field = if ($field -in @('layerDigests', 'diffIds')) {
    @('sha256:' + ('f' * 64))
  } else {
    'sha256:' + ('f' * 64)
  }
  Write-OperationsJson -Path $path -Value $manifest
  $mismatchHash = (Get-FileHash -LiteralPath $path).Hash
  $rejected = $false
  try {
    Read-VerifiedReleaseBundle -Directory $fixture -ExpectedSourceSha $sha -ExpectedRunId $run -ExpectedManifestSha256 $mismatchHash | Out-Null
  } catch {
    $rejected = $true
  }
  if (!$rejected) { throw "Declared image substitution was accepted: $field" }
  $images[0].$field = $saved
}
# Legacy IDs are accepted only after deriving their config/platform identities from the
# same fully verified archive, with the source scan still bound to the legacy runtime ID.
$manifest.schemaVersion = 1
$manifest.images = @($images | ForEach-Object {
    @{service = $_.service; reference = $_.reference; revision = $_.revision; id = $_.sourceRuntimeId }
  })
Write-OperationsJson -Path $path -Value $manifest
[void](Read-VerifiedReleaseBundle -Directory $fixture -ExpectedSourceSha $sha -ExpectedRunId $run -ExpectedManifestSha256 (Get-FileHash -LiteralPath $path).Hash)
$manifest.schemaVersion = 2
$manifest.images = $images
$manifest.migrationHashFormat = 'unknown-format'
Write-OperationsJson -Path $path -Value $manifest
$unknownHash = (Get-FileHash -LiteralPath $path).Hash
$rejected = $false
try {
  Read-VerifiedReleaseBundle -Directory $fixture -ExpectedSourceSha $sha -ExpectedRunId $run -ExpectedManifestSha256 $unknownHash | Out-Null
} catch {
  $rejected = $true
}
if (!$rejected) { throw 'Unknown migration hash format was accepted.' }
$manifest.migrationHashFormat = 'utf8-lf-v1'
Write-OperationsJson -Path $path -Value $manifest
$hash = (Get-FileHash -LiteralPath $path).Hash
foreach ($case in @('source', 'run', 'hash', 'archive')) {
  $source = $sha
  $expectedRun = $run
  $expectedHash = $hash
  if ($case -eq 'source') {
    $source = 'b' * 40
  }
  if ($case -eq 'run') {
    $expectedRun = '999'
  }
  if ($case -eq 'hash') {
    $expectedHash = '0' * 64
  }
  if ($case -eq 'archive') {
    [IO.File]::AppendAllText((Join-Path $fixture 'application-images.tar'), 'corrupt')
  }
  $rejected = $false
  try {
    Read-VerifiedReleaseBundle -Directory $fixture -ExpectedSourceSha $source -ExpectedRunId $expectedRun -ExpectedManifestSha256 $expectedHash | Out-Null
  } catch {
    $rejected = $true
  }
  if (!$rejected) { throw "Release boundary accepted $case mismatch." }
}
$images = @(New-ReleaseOciFixture -Path (Join-Path $fixture 'application-images.tar') -SourceSha $sha -Services @('mysql', 'server', 'web'))
$manifest.schemaVersion = 3
$manifest.images = $images
Write-OperationsJson -Path (Join-Path $fixture 'security/summary.json') -Value @($images | ForEach-Object { @{service = $_.service; status = 'passed'; imageId = $_.sourceRuntimeId } })
$manifest.files = @(Get-ChildItem -LiteralPath $fixture -File -Recurse | Where-Object Name -CNE 'release-manifest.json' | ForEach-Object { @{path = [IO.Path]::GetRelativePath($fixture, $_.FullName).Replace('\', '/'); bytes = $_.Length; sha256 = (Get-FileHash -LiteralPath $_.FullName).Hash } })
Write-OperationsJson -Path $path -Value $manifest
if (@((Read-VerifiedReleaseBundle -Directory $fixture -ExpectedSourceSha $sha -ExpectedRunId $run -ExpectedManifestSha256 (Get-FileHash $path).Hash).images).Count -ne 3) {
  throw 'Version 3 did not verify MySQL.'
}
$images[0].configDigest = 'sha256:' + ('f' * 64)
Write-OperationsJson -Path $path -Value $manifest
$rejected = $false
try {
  Read-VerifiedReleaseBundle -Directory $fixture -ExpectedSourceSha $sha -ExpectedRunId $run -ExpectedManifestSha256 (Get-FileHash $path).Hash | Out-Null
} catch {
  $rejected = $true
}
if (!$rejected) { throw 'Substituted MySQL identity was accepted.' }
$images = @(New-ReleaseOciFixture -Path (Join-Path $fixture 'application-images.tar') -SourceSha $sha -Services @('mysql', 'redis', 'server', 'web'))
$manifest.schemaVersion = 4
$manifest.images = $images
Write-OperationsJson -Path (Join-Path $fixture 'security/summary.json') -Value @($images | ForEach-Object { @{service = $_.service; status = 'passed'; imageId = $_.sourceRuntimeId } })
$manifest.files = @(Get-ChildItem -LiteralPath $fixture -File -Recurse | Where-Object Name -CNE 'release-manifest.json' | ForEach-Object { @{path = [IO.Path]::GetRelativePath($fixture, $_.FullName).Replace('\', '/'); bytes = $_.Length; sha256 = (Get-FileHash -LiteralPath $_.FullName).Hash } })
Write-OperationsJson -Path $path -Value $manifest
if (@((Read-VerifiedReleaseBundle -Directory $fixture -ExpectedSourceSha $sha -ExpectedRunId $run -ExpectedManifestSha256 (Get-FileHash $path).Hash).images).Count -ne 4) {
  throw 'Version 4 did not verify Redis.'
}
# Version 5 keeps historical readers unchanged but strictly allowlists the complete
# artifact file set and binds its public receipt to the successful original run.
$manifest.schemaVersion = 5
[IO.File]::WriteAllText((Join-Path $fixture 'runtime-sources.tar.gz'),'synthetic-covered-source')
Write-OperationsJson -Path (Join-Path $fixture 'security/evidence.json') -Value @{format='campuseats-public-evidence-v1';source=$sha;run=$run;attempt=1;state='success'}
$manifest.files = @(Get-ChildItem -LiteralPath $fixture -File -Recurse | Where-Object Name -CNE 'release-manifest.json' | ForEach-Object { @{path = [IO.Path]::GetRelativePath($fixture, $_.FullName).Replace('\', '/'); bytes = $_.Length; sha256 = (Get-FileHash -LiteralPath $_.FullName).Hash } })
Write-OperationsJson -Path $path -Value $manifest
[void](Read-VerifiedReleaseBundle -Directory $fixture -ExpectedSourceSha $sha -ExpectedRunId $run -ExpectedManifestSha256 (Get-FileHash $path).Hash)
[IO.File]::WriteAllText((Join-Path $fixture 'security/unreviewed-original.log'),'synthetic-private-sentinel')
$refused=$false
try { [void](Read-VerifiedReleaseBundle -Directory $fixture -ExpectedSourceSha $sha -ExpectedRunId $run -ExpectedManifestSha256 (Get-FileHash $path).Hash) }
catch { if($_.Exception.Message -notlike 'Unlisted on-disk release artifact member*'){throw}; $refused=$true }
if(!$refused){throw 'Version 5 accepted an unlisted plaintext original.'}
$images[1].configDigest = 'sha256:' + ('f' * 64)
Write-OperationsJson -Path $path -Value $manifest
$rejected = $false
try {
  Read-VerifiedReleaseBundle -Directory $fixture -ExpectedSourceSha $sha -ExpectedRunId $run -ExpectedManifestSha256 (Get-FileHash $path).Hash | Out-Null
} catch { $rejected = $true }
if (!$rejected) { throw 'Substituted Redis identity was accepted.' }
# Verify the current export-only source inventory gate without changing historical schemas.
$patchRoot = New-SecureDirectory -Path (Join-Path $fixture 'source-patch-fixture')
$sourceInventory = New-SecureDirectory -Path (Join-Path $patchRoot 'mysql-baseos-patches')
$id = 'sha256:' + ('a' * 64)
Write-OperationsJson -Path (Join-Path $sourceInventory 'inventory.json') -Value @{mysqlImageId=$id}
$sourceArchive = Join-Path $fixture 'source-patch-fixture.tar.gz'
& tar -czf $sourceArchive -C $patchRoot .
if ($LASTEXITCODE -ne 0) { throw 'Cannot create source fixture archive.' }
Assert-MySqlPatchSourceIdentity -Archive $sourceArchive -ExpectedImageId $id
$rejected = $false
try { Assert-MySqlPatchSourceIdentity -Archive $sourceArchive -ExpectedImageId ('sha256:' + ('b' * 64)) }
catch { $rejected = $true }
if (!$rejected) { throw 'Substituted MySQL patch sources were accepted.' }
Write-Host 'Release bundle: V1-V5 source/run, public allowlist, two/three/four-image graphs, dependency identity, patch source identity and archive hashes fail closed; no Docker writes were used.'
} finally {
  Move-ProjectFileToRecycleBin -Path $fixture
}
