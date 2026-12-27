param([Parameter(Mandatory = $true)][string]$BackupDirectory, [string]$MySqlImage = 'mysql:8.4', [string]$NativeDockerExecutable = 'docker', [string[]]$NativeDockerPrefixArguments = @())
$ErrorActionPreference = 'Stop'
$taskRoot = Split-Path $PSScriptRoot -Parent
. (Join-Path $PSScriptRoot 'operations-support.ps1')
. (Join-Path $PSScriptRoot 'lib/native-file-transfer.ps1')
$backupRoot = [IO.Path]::GetFullPath($BackupDirectory)
if (-not $backupRoot.StartsWith([IO.Path]::GetFullPath((Join-Path $taskRoot '.local')) + [IO.Path]::DirectorySeparatorChar)) {
  throw 'Expected local protected backup.'
}
$manifest = Get-Content -LiteralPath (Join-Path $backupRoot 'sha256.json') -Raw | ConvertFrom-Json
Assert-BackupInventory -Root $backupRoot -Entries $manifest -Restore
foreach ($file in $manifest) {
  $path = [IO.Path]::GetFullPath((Join-Path $backupRoot $file.path))
  if (-not $path.StartsWith($backupRoot + [IO.Path]::DirectorySeparatorChar)) {
    throw 'Invalid backup manifest path'
  }
  if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $file.sha256) {
    throw "Backup hash mismatch: $($file.path)"
  }
}
$restoreToken = [guid]::NewGuid().ToString('N')
$name = 'campuseats-restore-' + (Get-Date -Format 'yyyyMMddHHmmss') + '-' + $restoreToken.Substring(0, 12)
$createdContainerId = $null
$bytes = New-Object byte[] 24
[Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
$password = -join ($bytes | ForEach-Object {
    $_.ToString('x2')
  })
$secretFile = $null
$restoreFailure = $null
$restoreFiles = $null
$cleanupErrors = [Collections.Generic.List[string]]::new()
try {
  # Register cleanup ownership only after exclusive creation, before writing sensitive bytes.
  $secretPath = Join-Path $taskRoot ".local/$name.env"
  Assert-NoSecurePathLinks -Path $secretPath
  $reservation = [IO.File]::Open($secretPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
  $secretFile = $secretPath
  $reservation.Dispose()
  Write-SecureTextFile -Path $secretFile -Content "MYSQL_ROOT_PASSWORD=$password`nMYSQL_DATABASE=sky_take_out`n"
  $created = (& docker run -d --name $name --label campuseats.purpose=restore-check --label ('campuseats.restore-token=' + $restoreToken) --memory 768m --env-file $secretFile $MySqlImage) -join ''
  if ($LASTEXITCODE -ne 0 -or $created -notmatch '^[a-f0-9]{64}$') {
    throw 'Restore container creation failed'
  }
  $createdContainerId = $created
  $ready = $false
  for ($i = 0; $i -lt 60; $i++) {
    docker exec $createdContainerId sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysql -h 127.0.0.1 -u root sky_take_out -Nse "SELECT 1"' 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) {
      $ready = $true
      break
    }
    Start-Sleep -Seconds 2
  }
  if (-not $ready) { throw 'Restore database did not start' }
  Invoke-NativeFileTransfer -InputFile (Join-Path $backupRoot 'database.sql') -Executable $NativeDockerExecutable -Arguments (@($NativeDockerPrefixArguments) + @('exec', '-i', $createdContainerId, 'sh', '-c', 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysql --default-character-set=utf8mb4 -u root sky_take_out'))
  $result = docker exec $createdContainerId sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysql -u root sky_take_out -Nse "SELECT COUNT(*) orders FROM orders; SELECT COUNT(*) details FROM order_detail; SELECT COUNT(*) users FROM user; SELECT COUNT(*) FROM refund_task; SELECT COUNT(*) FROM outbox_event; SELECT COUNT(*) FROM daily_quota; SELECT COUNT(*) FROM orders o LEFT JOIN user u ON u.id=o.user_id WHERE u.id IS NULL; SELECT COUNT(*) FROM daily_quota WHERE total<reserved+consumed OR reserved<0 OR consumed<0; SELECT COUNT(*) FROM order_detail d LEFT JOIN orders o ON o.id=d.order_id WHERE o.id IS NULL;"'
  if ($LASTEXITCODE -ne 0) { throw 'Restore checks failed' }
  $expected = @(Get-Content -LiteralPath (Join-Path $backupRoot 'source-counts.txt'))
  if (($result[0..5] -join ',') -ne ($expected -join ',')) {
    throw 'Restored row counts do not match source.'
  }
  if ($result[6] -ne '0' -or $result[7] -ne '0' -or $result[8] -ne '0') {
    throw 'Restored ownership, quota or detail integrity check failed.'
  }
  $tables = @('orders', 'order_detail', 'user', 'employee', 'address_book', 'dish', 'dish_flavor', 'setmeal', 'setmeal_dish', 'campus_building', 'shop_settings', 'refund_task', 'outbox_event', 'daily_quota', 'order_reservation', 'audit_log')
  if (Test-Path -LiteralPath (Join-Path $backupRoot 'tables.txt')) {
    $tables = @(Get-Content -LiteralPath (Join-Path $backupRoot 'tables.txt'))
  }
  if (@($tables | Where-Object { $_ -notmatch '^[a-zA-Z0-9_]+$' }).Count) {
    throw 'Invalid table inventory.'
  }
  $checksumSql = 'CHECKSUM TABLE ' + ($tables -join ',') + ' EXTENDED;'
  $restoredChecksums = $checksumSql | docker exec -i $createdContainerId sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysql -u root sky_take_out -N'
  if ($LASTEXITCODE -ne 0 -or ($restoredChecksums -join ',') -ne ((Get-Content -LiteralPath (Join-Path $backupRoot 'table-checksums.txt')) -join ',')) {
    throw 'Restored business table checksums differ.'
  }
  if (Test-Path -LiteralPath (Join-Path $backupRoot 'all-table-counts.txt')) {
    $allCountSql = ($tables | ForEach-Object { "SELECT '$_',COUNT(*) FROM $_;" }) -join ' '
    $restoredCounts = $allCountSql | docker exec -i $createdContainerId sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysql -u root sky_take_out -N'
    if ($LASTEXITCODE -ne 0 -or ($restoredCounts -join ',') -ne ((Get-Content -LiteralPath (Join-Path $backupRoot 'all-table-counts.txt')) -join ',')) {
      throw 'Full table counts differ.'
    }
  }
  if ($tables -contains 'checkout') {
    $integritySql = 'SELECT COUNT(*) FROM orders o LEFT JOIN store s ON s.id=o.store_id LEFT JOIN checkout c ON c.id=o.checkout_id WHERE s.id IS NULL OR c.id IS NULL OR o.campus_id<>s.campus_id OR o.refunded_cents<0 OR o.reserved_refund_cents<0 OR o.refunded_cents+o.reserved_refund_cents>o.paid_cents; SELECT COUNT(*) FROM checkout c WHERE c.total_cents<>(SELECT COALESCE(SUM(ROUND(o.amount*100)),0) FROM orders o WHERE o.checkout_id=c.id); SELECT COUNT(*) FROM order_detail WHERE refunded_quantity<0 OR reserved_quantity<0 OR refunded_quantity+reserved_quantity>number;'
    $integrity = $integritySql | docker exec -i $createdContainerId sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysql -u root sky_take_out -N'
    if ($LASTEXITCODE -ne 0 -or @($integrity | Where-Object { $_ -ne '0' }).Count) {
      throw 'Platform ownership or money invariants failed.'
    }
  }
  # Never add a second, unmanifested copy to the backup, even if the host cannot recycle it.
  $uploadPath = Join-Path $taskRoot ".local/restore-files-$restoreToken"
  Assert-NoSecurePathLinks -Path $uploadPath
  $restoreFiles = (New-Item -ItemType Directory -Path $uploadPath -ErrorAction Stop).FullName
  Set-SecurePathPermissions -Path $restoreFiles
  $restoreUploads = Join-Path $restoreFiles 'uploads'
  Copy-Item -LiteralPath (Join-Path $backupRoot 'uploads') -Destination $restoreUploads -Recurse -Force
  foreach ($file in $manifest | Where-Object {
      $_.path -match '^uploads[/\\]'
    }) {
    $target = Join-Path $restoreUploads ($file.path -replace '^uploads[/\\]?', '')
    if ((Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash -ne $file.sha256) {
      throw 'Restored upload hash mismatch'
    }
  }
  $result | Set-Content -LiteralPath (Join-Path $backupRoot 'restore-check.txt') -Encoding utf8
  Write-Host "Restored into independent container $name. Counts and integrity results: restore-check.txt"
} catch {
  $restoreFailure = $_
  throw
} finally {
  try {
    if ($createdContainerId) {
      $actualToken = (& docker inspect --format '{{index .Config.Labels "campuseats.restore-token"}}' $createdContainerId 2>$null) -join ''
      if ($LASTEXITCODE -ne 0 -or $actualToken -cne $restoreToken) {
        throw 'Restore cleanup ownership token mismatch; no container was removed.'
      }
      & docker rm -f -v $createdContainerId | Out-Null
      if ($LASTEXITCODE -ne 0) { throw 'Owned restore container cleanup failed.' }
    }
  } catch {
    $cleanupErrors.Add("Container $createdContainerId $($_.Exception.Message)")
  }
  foreach ($path in @($restoreFiles, $secretFile)) {
    if (!$path) { continue }
    try {
      Move-ProjectFileToRecycleBin -Path $path
      if (Test-Path -LiteralPath $path) {
        if ($IsWindows) { throw 'Path still exists after recycling' }
        Write-Warning "Protected temporary path retained until runner disposal or manual recycling: $path"
      }
    } catch {
      $cleanupErrors.Add("$path $($_.Exception.Message)")
    }
  }
  if ($cleanupErrors.Count) {
    $message = 'Restore cleanup failed: ' + ($cleanupErrors -join '; ')
    if ($restoreFailure) {
      Write-Warning $message
    } else {
      throw $message
    }
  }
}
