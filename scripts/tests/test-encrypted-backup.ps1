$ErrorActionPreference = 'Stop'
$scriptsDir = Split-Path $PSScriptRoot -Parent
. (Join-Path $scriptsDir 'operations-support.ps1')
. (Join-Path $scriptsDir 'encrypted-backups.ps1')
$root = Split-Path $scriptsDir -Parent
# Observe this invocation only. Linux CI retains protected files until runner disposal.
$failRecycle = $false
$recycle = ${function:Move-ProjectFileToRecycleBin}
$recycled = [Collections.Generic.List[string]]::new()
function Move-ProjectFileToRecycleBin {
  param([string]$Path)
  & $recycle -Path $Path
  $recycled.Add($Path)
  if ($failRecycle) { throw 'Simulated recycle error.' }
}
function Assert-StageCleanup([string]$Kind) {
  $parent = Join-Path $root ".local/$Kind-stage"
  if ($recycled.Count -ne 1 -or (Split-Path $recycled[0] -Parent) -ne $parent) {
    throw "Expected cleanup of this $Kind work directory."
  }
  if ($IsWindows -and (Test-Path -LiteralPath $recycled[0])) {
    throw "Windows retained a temporary $Kind directory."
  }
  $recycled.Clear()
}

$fixture = New-SecureDirectory -Path (Join-Path $root ('.local/encrypted-backup-test-' + [guid]::NewGuid().ToString('N')))
try {
$source = New-SecureDirectory -Path (Join-Path $fixture 'source')
New-SecureDirectory -Path (Join-Path $source 'uploads/.private') | Out-Null
foreach ($name in @('database.sql', 'source-counts.txt', 'all-table-counts.txt', 'tables.txt', 'table-checksums.txt', 'images.json', 'mounts.txt', '.env', 'uploads/.private/evidence.png')) {
  Write-SecureTextFile -Path (Join-Path $source $name) -Content ('isolated-' + $name)
}
Write-SecureTextFile -Path (Join-Path $source 'uploads/.private/empty.dat') -Content ''
$entries = @(Get-ChildItem -LiteralPath $source -File -Recurse -Force | ForEach-Object { [ordered]@{path = [IO.Path]::GetRelativePath($source, $_.FullName); bytes = $_.Length; sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash } })
Write-OperationsJson -Path (Join-Path $source 'sha256.json') -Value $entries
Write-OperationsJson -Path (Join-Path $source 'verified.json') -Value @{project = 'campuseats-encrypted-fixture'; verifiedAt = [DateTimeOffset]::UtcNow.ToString('o'); manifestSha256 = (Get-FileHash -LiteralPath (Join-Path $source 'sha256.json') -Algorithm SHA256).Hash }
$age = Get-PinnedAge
$keygen = Join-Path (Split-Path $age -Parent) ('age-keygen' + $(if ($IsWindows) { '.exe' } else { '' }))
$identity = Join-Path $fixture 'identity.txt'
$private = (& $keygen 2>$null) -join "`n"
if ($LASTEXITCODE -ne 0) { throw 'Fixture key generation failed.' }
Write-SecureTextFile -Path $identity -Content $private
$private = $null
Set-SecurePathPermissions -Path $identity
$recipient = (& $keygen -y $identity) -join ''
if ($LASTEXITCODE -ne 0) { throw 'Fixture public key extraction failed.' }
$rejected = $false
try {
  Copy-EncryptedBackupReplica -Source $source -ReplicaDirectory (Join-Path $fixture 'missing-recipient') -ProjectName 'campuseats-encrypted-fixture' -Recipient '' -AgeExecutable $age | Out-Null
} catch {
  $rejected = $true
}
if (!$rejected -or (Test-Path -LiteralPath (Join-Path $fixture 'missing-recipient'))) {
  throw 'Missing public recipient allowed an export.'
}
$replica = Copy-EncryptedBackupReplica -Source $source -ReplicaDirectory (Join-Path $fixture 'replicas') -ProjectName 'campuseats-encrypted-fixture' -Recipient $recipient -AgeExecutable $age
Assert-StageCleanup encryption
if ((Find-VerifiedEncryptedBackupReplica -ReplicaDirectory (Join-Path $fixture 'replicas') -ProjectName 'campuseats-encrypted-fixture') -cne $replica) {
  throw 'Encrypted replica was not recognized.'
}
if (@(Get-ChildItem -LiteralPath $replica -File -Force).Count -ne 2 -or (Test-Path -LiteralPath (Join-Path $replica '.env'))) {
  throw 'Plaintext or private key was exported.'
}
$restored = Expand-EncryptedBackupReplica -ReplicaDirectory $replica -Destination (Join-Path $fixture 'decrypted') -IdentityFile $identity -AgeExecutable $age
if ([IO.File]::ReadAllText((Join-Path $restored '.env')) -cne 'isolated-.env') {
  throw 'Decrypted backup mismatch.'
}
if ((Get-Item -LiteralPath (Join-Path $restored 'uploads/.private/empty.dat') -Force).Length -ne 0) {
  throw 'An empty upload changed during recovery.'
}
Assert-StageCleanup decryption
$empty = New-SecureDirectory -Path (Join-Path $fixture 'empty')
New-SecureDirectory -Path (Join-Path $empty 'uploads') | Out-Null
$rootFiles = @($entries | Where-Object { !$_.path.StartsWith('uploads') })
foreach ($file in $rootFiles) { Copy-Item -LiteralPath (Join-Path $source $file.path) -Destination $empty -Force }
Write-OperationsJson -Path (Join-Path $empty 'sha256.json') -Value $rootFiles
Write-OperationsJson -Path (Join-Path $empty 'verified.json') -Value @{project = 'campuseats-empty'; verifiedAt = [DateTimeOffset]::UtcNow.ToString('o'); manifestSha256 = (Get-FileHash -LiteralPath (Join-Path $empty 'sha256.json')).Hash }
$emptyReplica = Copy-EncryptedBackupReplica -Source $empty -ReplicaDirectory (Join-Path $fixture 'empty-replicas') -ProjectName 'campuseats-empty' -Recipient $recipient -AgeExecutable $age
Assert-StageCleanup encryption
$emptyRestored = Expand-EncryptedBackupReplica -ReplicaDirectory $emptyReplica -Destination (Join-Path $fixture 'empty-restored') -IdentityFile $identity -AgeExecutable $age
Assert-StageCleanup decryption
$uploads = Join-Path $emptyRestored 'uploads'
if (!(Test-Path -LiteralPath $uploads -PathType Container) -or (Get-ChildItem -LiteralPath $uploads -Force)) {
  throw 'An empty upload volume must survive the archive round trip.'
}
$failedExport = Join-Path $fixture 'failed-export'
try {
  Copy-EncryptedBackupReplica -Source $source -ReplicaDirectory $failedExport -ProjectName 'different-project' -Recipient $recipient -AgeExecutable $age | Out-Null
  throw 'Invalid source marker accepted.'
} catch {
  if ($_.Exception.Message -ne 'Verified backup marker is invalid.') { throw }
}
Assert-StageCleanup encryption
if (Test-Path -LiteralPath $failedExport) { throw 'Unexpected export after marker failure.' }

# Fail after reading the full archive. Preserve the caller's output even on validation failure.
$recordPath = Join-Path $replica 'encrypted-replica.json'
$record = Get-Content -LiteralPath $recordPath -Raw | ConvertFrom-Json
$manifestHash = $record.sourceManifestSha256
$record.sourceManifestSha256 = '0' * 64
Write-OperationsJson -Path $recordPath -Value $record
$failedDestination = Join-Path $fixture 'bad-manifest'
try {
  Expand-EncryptedBackupReplica -ReplicaDirectory $replica -Destination $failedDestination -IdentityFile $identity -AgeExecutable $age | Out-Null
  throw 'Mismatched source manifest accepted.'
} catch {
  if ($_.Exception.Message -ne 'Decrypted source manifest differs.') { throw }
}
Assert-StageCleanup decryption
foreach ($directory in @($source, $restored, $failedDestination)) {
  if ((Get-FileHash -LiteralPath (Join-Path $directory 'sha256.json')).Hash -cne $manifestHash) {
    throw 'The original backup or a requested destination was changed during cleanup.'
  }
}
$record.sourceManifestSha256 = $manifestHash
Write-OperationsJson -Path $recordPath -Value $record

$badIdentity = Join-Path $fixture 'wrong-identity.txt'
$private = (& $keygen 2>$null) -join "`n"
if ($LASTEXITCODE -ne 0) { throw 'Wrong fixture key creation failed.' }
Write-SecureTextFile -Path $badIdentity -Content $private
$private = $null
$rejected = $false
try {
  Expand-EncryptedBackupReplica -ReplicaDirectory $replica -Destination (Join-Path $fixture 'wrong-key') -IdentityFile $badIdentity -AgeExecutable $age | Out-Null
} catch {
  $rejected = $true
}
if (!$rejected -or (Test-Path -LiteralPath (Join-Path $fixture 'wrong-key/verified.json'))) {
  throw 'Wrong key accepted.'
}
Assert-StageCleanup decryption
$cipher = Join-Path $replica 'backup.tar.gz.age'
$bytes = [IO.File]::ReadAllBytes($cipher)
$bytes[$bytes.Length - 1] = $bytes[$bytes.Length - 1] -bxor 1
[IO.File]::WriteAllBytes($cipher, $bytes)
$rejected = $false
try {
  Expand-EncryptedBackupReplica -ReplicaDirectory $replica -Destination (Join-Path $fixture 'corrupt') -IdentityFile $identity -AgeExecutable $age | Out-Null
} catch {
  $rejected = $true
}
if (!$rejected) { throw 'Corrupt ciphertext accepted.' }
$record = Get-Content -LiteralPath (Join-Path $replica 'encrypted-replica.json') -Raw | ConvertFrom-Json
$record.archiveSha256 = (Get-FileHash -LiteralPath $cipher -Algorithm SHA256).Hash
Write-OperationsJson -Path (Join-Path $replica 'encrypted-replica.json') -Value $record
$rejected = $false
try {
  Expand-EncryptedBackupReplica -ReplicaDirectory $replica -Destination (Join-Path $fixture 'bad-authentication') -IdentityFile $identity -AgeExecutable $age | Out-Null
} catch {
  $rejected = $true
}
if (!$rejected -or (Test-Path -LiteralPath (Join-Path $fixture 'bad-authentication/verified.json'))) {
  throw 'age authenticated corrupted ciphertext.'
}
Assert-StageCleanup decryption
& (Join-Path $scriptsDir 'ops-schedule.ps1') -OutputDirectory (Join-Path $fixture 'schedules')
$xml = [xml](Get-Content -LiteralPath (Join-Path $fixture 'schedules/campuseats-v1-Backup.xml') -Raw)
if ($xml.Task.Triggers.CalendarTrigger.StartBoundary -notmatch '^\d{4}-\d{2}-\d{2}T03:00:00\+08:00$' -or $xml.Task.Settings.StartWhenAvailable -cne 'false') {
  throw 'Shanghai schedule or maintenance-window policy mismatch.'
}
# A cleanup failure must not hide the original error or emit an apparently successful path.
$failRecycle = $true
$output = [Collections.Generic.List[string]]::new()
try {
  Invoke-BackupStage encryption { 'published' } | ForEach-Object { $output.Add($_) }
  throw 'Cleanup failure was ignored.'
} catch {
  if ($_.Exception.Message -notlike 'Backup stage cleanup failed*Simulated recycle error.' -or $output.Count) { throw }
}
Assert-StageCleanup encryption
try {
  Invoke-BackupStage decryption { throw 'Primary failure.' }
  throw 'Primary failure was ignored.'
} catch {
  if ($_.Exception.Message -ne 'Primary failure.') { throw }
}
Assert-StageCleanup decryption
$failRecycle = $false

} finally {
  & $recycle -Path $fixture
}
Write-Host 'Encrypted backups: pinned real age roundtrip, public-only export, missing/wrong key, corruption rejection, stage cleanup and schedule preview passed.'
