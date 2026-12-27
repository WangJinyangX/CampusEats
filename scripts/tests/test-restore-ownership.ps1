# Two overlapping recovery contexts share the same wall-clock second. Docker itself is a fixture.
$ErrorActionPreference = 'Stop'
$scriptsDir = Split-Path $PSScriptRoot -Parent
. (Join-Path $scriptsDir 'secure-files.ps1')
$root = Split-Path $scriptsDir -Parent
$fixture = New-SecureDirectory -Path (Join-Path $root ('.local/restore-ownership-test-' + [guid]::NewGuid().ToString('N')))
foreach ($name in @('first', 'second')) {
  $directory = New-SecureDirectory -Path (Join-Path $fixture $name)
  New-SecureDirectory -Path (Join-Path $directory 'uploads') | Out-Null
  [IO.File]::WriteAllText((Join-Path $directory 'database.sql'), 'fixture SQL')
  [IO.File]::WriteAllText((Join-Path $directory 'uploads/example.png'), 'fixture image')
  @('1', '1', '1', '0', '0', '0') | Set-Content -LiteralPath (Join-Path $directory 'source-counts.txt')
  @('orders', 'order_detail', 'user') | Set-Content -LiteralPath (Join-Path $directory 'tables.txt')
  @('sky_take_out.orders 1', 'sky_take_out.order_detail 2', 'sky_take_out.user 3') | Set-Content -LiteralPath (Join-Path $directory 'table-checksums.txt')
  $entries = @(Get-ChildItem -LiteralPath $directory -File -Recurse -Force | ForEach-Object { @{path = [IO.Path]::GetRelativePath($directory, $_.FullName); bytes = $_.Length; sha256 = (Get-FileHash -LiteralPath $_.FullName).Hash } })
  $entries | ConvertTo-Json -AsArray | Set-Content -LiteralPath (Join-Path $directory 'sha256.json')
}
$global:restoreOwnershipFirstId = 'a' * 64
$global:restoreOwnershipToken = $null
$global:restoreOwnershipNames = [Collections.Generic.List[string]]::new()
$global:restoreOwnershipRemoved = [Collections.Generic.List[string]]::new()
$global:restoreOwnershipNested = $false
$global:restoreOwnershipSecondFailed = $false
$global:restoreOwnershipScript = Join-Path $scriptsDir 'restore-check.ps1'
$global:restoreOwnershipSecond = Join-Path $fixture 'second'
function global:Get-Date {
  param([string]$Format)
  $date = [datetime]::new(2026, 10, 26, 3, 0, 0)
  if ($scenario -eq 'existing-env' -and $Format -eq 'yyyyMMddHHmmss') {
    $path = Join-Path $root ('.local/campuseats-restore-20261026030000-' + $restoreToken.Substring(0, 12) + '.env')
    [IO.File]::Copy((Join-Path $first 'database.sql'), $path, $false)
    $collision.Path = $path
  }
  if ($Format) {
    return $date.ToString($Format)
  }
  return $date
}
function global:docker {
  $global:LASTEXITCODE = 0
  $a = @($args)
  if ($a[0] -eq 'run') {
    $name = $a[[Array]::IndexOf($a, '--name') + 1]
    $global:restoreOwnershipNames.Add($name)
    if ($global:restoreOwnershipNested) {
      $global:LASTEXITCODE = 1
      return
    }
    $label = @($a | Where-Object { $_ -like 'campuseats.restore-token=*' })
    if ($label.Count -ne 1) { throw 'A unique recovery token was not supplied.' }
    $global:restoreOwnershipToken = $label[0].Substring('campuseats.restore-token='.Length)
    if ($scenario -eq 'existing-dir') {
      $path = Join-Path $root ".local/restore-files-$global:restoreOwnershipToken"
      $collision.Path = (New-Item -ItemType Directory -Path $path -ErrorAction Stop).FullName
      [IO.File]::Copy((Join-Path $first 'database.sql'), (Join-Path $collision.Path 'sentinel'), $false)
    }
    # The first fake container now exists. A second context fails at its create boundary before
    # the first caller has received its successful ID, reproducing the old name-cleanup hazard.
    if ($scenario -ne 'overlap') { return $global:restoreOwnershipFirstId }
    $global:restoreOwnershipNested = $true
    try {
      & $global:restoreOwnershipScript -BackupDirectory $global:restoreOwnershipSecond
    } catch {
      $global:restoreOwnershipSecondFailed = $true
    }
    if (!$global:restoreOwnershipSecondFailed -or $global:restoreOwnershipRemoved.Count) {
      throw 'Failed concurrent creation removed another recovery context.'
    }
    $global:restoreOwnershipNested = $false
    $global:LASTEXITCODE = 0
    return $global:restoreOwnershipFirstId
  }
  if ($a[0] -eq 'exec') {
    if ($a -notcontains $global:restoreOwnershipFirstId) {
      throw 'Recovery used a mutable container name instead of its exact ID.'
    }
    if ($a[-1] -like '*SELECT COUNT(*) orders*') {
      return @('1', '1', '1', '0', '0', '0', '0', '0', '0')
    }
    $sql = $input | Out-String
    if ($sql -like '*CHECKSUM TABLE*') {
      return @('sky_take_out.orders 1', 'sky_take_out.order_detail 2', 'sky_take_out.user 3')
    }
    if ($a[-1] -like '*SELECT 1*') { return '1' }
    return
  }
  if ($a[0] -eq 'inspect') {
    if ($a[-1] -cne $global:restoreOwnershipFirstId -or $a[2] -notlike '*campuseats.restore-token*') {
      throw 'Cleanup inspected a name or only a shared-purpose label.'
    }
    if ($scenario -eq 'token') { return 'different-owner' }
    return $global:restoreOwnershipToken
  }
  if ($a[0] -eq 'rm') {
    if ($a[-1] -cne $global:restoreOwnershipFirstId) { throw 'Cleanup removed an unrelated resource.' }
    if ($scenario -eq 'remove') { $global:LASTEXITCODE = 1; return }
    $global:restoreOwnershipRemoved.Add($a[-1])
    return
  }
  throw 'Unexpected recovery Docker request.'
}
function Copy-Item {
  param([string]$LiteralPath, [string]$Destination, [switch]$Recurse, [switch]$Force)
  $copies.Add($Destination)
  Microsoft.PowerShell.Management\Copy-Item @PSBoundParameters
  if ($scenario -eq 'interrupt') { throw 'Interrupted upload copy' }
  if ($scenario -eq 'corrupt') {
    [IO.File]::WriteAllText((Join-Path $Destination 'example.png'), 'corrupted')
  }
}
try {
  $copies = [Collections.Generic.List[string]]::new()
  $first = Join-Path $fixture 'first'
  $manifestPath = Join-Path $first 'sha256.json'
  $entries = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
  foreach ($omission in @('database.sql', 'uploads/example.png')) {
    $entries | Where-Object { $_.path.Replace('\', '/') -ne $omission } | ConvertTo-Json -AsArray | Set-Content -LiteralPath $manifestPath
    $failure = ''
    try { & $global:restoreOwnershipScript -BackupDirectory $first } catch { $failure = $_.Exception.Message }
    $expected = if ($omission -eq 'database.sql') { 'Backup manifest is incomplete.' } else { 'Unlisted backup upload.' }
    if ($failure -ne $expected -or $global:restoreOwnershipNames.Count) { throw "Missing $omission did not stop recovery before Docker: $failure" }
  }
  $entries | ConvertTo-Json -AsArray | Set-Content -LiteralPath $manifestPath
  $scenario = 'overlap'
  $nativeFixture = 'const args=process.argv.slice(1);if(args[0]!=="exec"||args[1]!=="-i"||args[2]!=="a".repeat(64))process.exit(3);let chunks=[];process.stdin.on("data",x=>chunks.push(x));process.stdin.on("end",()=>{if(Buffer.concat(chunks).toString("utf8")!=="fixture SQL")process.exit(4)})'
  & (Join-Path $scriptsDir 'restore-check.ps1') -BackupDirectory (Join-Path $fixture 'first') -NativeDockerExecutable 'node' -NativeDockerPrefixArguments @('-e', $nativeFixture, '--')
  if ($global:restoreOwnershipNames.Count -ne 2 -or $global:restoreOwnershipNames[0] -ceq $global:restoreOwnershipNames[1] -or !$global:restoreOwnershipSecondFailed -or $global:restoreOwnershipRemoved.Count -ne 1) {
    throw 'Recovery context isolation was not proven.'
  }
  $receipt = Get-FileHash -LiteralPath (Join-Path $first 'restore-check.txt')
  foreach ($scenario in @('repeat', 'interrupt', 'corrupt', 'token', 'remove')) {
    $expected = @{
      repeat = ''
      interrupt = 'Interrupted upload copy'
      corrupt = 'Restored upload hash mismatch'
      token = 'ownership token mismatch'
      remove = 'Owned restore container cleanup failed'
    }[$scenario]
    $before = $global:restoreOwnershipRemoved.Count
    $failure = ''
    try {
      & $global:restoreOwnershipScript -BackupDirectory $first -NativeDockerExecutable 'node' -NativeDockerPrefixArguments @('-e', $nativeFixture, '--')
    } catch {
      $failure = $_.Exception.Message
    }
    if (($expected -and !$failure.Contains($expected)) -or (!$expected -and $failure)) {
      throw "Unexpected $scenario outcome: $failure"
    }
    $expectedRemovals = if ($scenario -in @('token', 'remove')) { 0 } else { 1 }
    if ($global:restoreOwnershipRemoved.Count -ne $before + $expectedRemovals) {
      throw "Wrong container cleanup for $scenario"
    }
    if ((Get-FileHash -LiteralPath $receipt.Path).Hash -ne $receipt.Hash) { throw 'Restore receipt changed' }
    foreach ($entry in (Get-Content -Raw -LiteralPath (Join-Path $first 'sha256.json') | ConvertFrom-Json)) {
      if ((Get-FileHash -LiteralPath (Join-Path $first $entry.path)).Hash -ne $entry.sha256) {
        throw "Source backup changed during $scenario"
      }
    }
  }
  foreach ($scenario in @('existing-env', 'existing-dir')) {
    $collision = @{Path = $null}
    $failed = $false
    $before = $global:restoreOwnershipNames.Count
    try {
      try {
        & $global:restoreOwnershipScript -BackupDirectory $first -NativeDockerExecutable 'node' -NativeDockerPrefixArguments @('-e', $nativeFixture, '--')
      } catch {
        $failed = $_.Exception.GetBaseException() -is [IO.IOException]
      }
      $sentinel = if ($scenario -eq 'existing-env') { $collision.Path } else { Join-Path $collision.Path 'sentinel' }
      if (!$failed -or [IO.File]::ReadAllText($sentinel) -cne 'fixture SQL') {
        throw "Pre-existing path was not preserved for $scenario"
      }
      if ($scenario -eq 'existing-env' -and $global:restoreOwnershipNames.Count -ne $before) {
        throw 'Started a restore despite environment collision'
      }
    } finally {
      if ($collision.Path) { Move-ProjectFileToRecycleBin -Path $collision.Path }
    }
  }
  if (($copies | Sort-Object -Unique).Count -ne 6 -or (Get-ChildItem -LiteralPath $first -Filter 'restore-files-*')) {
    throw 'Restored uploads must be isolated per attempt and kept outside the backup'
  }
  if ($IsWindows) {
    foreach ($copy in $copies) {
      if (Test-Path -LiteralPath (Split-Path $copy -Parent)) { throw 'Temporary upload directory retained' }
    }
    foreach ($name in $global:restoreOwnershipNames) {
      if (Test-Path -LiteralPath (Join-Path $root ".local/$name.env")) { throw 'Temporary environment retained' }
    }
  }
  Write-Host 'Restore ownership: overlap, existing file and directory, creation failure, repeat, interrupted copy, hash mismatch, token mismatch and removal failure passed.'
} finally {
  Move-ProjectFileToRecycleBin -Path $fixture
  Remove-Item Function:\docker, Function:\Get-Date -ErrorAction SilentlyContinue
  Remove-Variable restoreOwnershipFirstId, restoreOwnershipToken, restoreOwnershipNames, restoreOwnershipRemoved, restoreOwnershipNested, restoreOwnershipSecondFailed, restoreOwnershipScript, restoreOwnershipSecond -Scope Global -ErrorAction SilentlyContinue
}
