. (Join-Path $PSScriptRoot '../operations-support.ps1')

function New-FixtureBackup([string]$Destination) {
  [void][IO.Directory]::CreateDirectory((Join-Path $Destination 'uploads/.private'))
  foreach ($name in @('database.sql', 'source-counts.txt', 'all-table-counts.txt', 'tables.txt', 'table-checksums.txt', 'images.json', 'mounts.txt', '.env', 'uploads/.private/evidence.png')) {
    [IO.File]::WriteAllText((Join-Path $Destination $name), 'fixture-private-' + $name)
  }
  if ($IsWindows) {
    [IO.File]::SetAttributes((Join-Path $Destination '.env'), [IO.FileAttributes]::Hidden)
  }
  $entries = @(Get-ChildItem -LiteralPath $Destination -File -Recurse -Force | ForEach-Object { [ordered]@{path = [IO.Path]::GetRelativePath($Destination, $_.FullName); bytes = $_.Length; sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash } })
  Write-OperationsJson -Path (Join-Path $Destination 'sha256.json') -Value $entries
  Write-OperationsJson -Path (Join-Path $Destination 'verified.json') -Value @{project = 'campuseats-v1'; verifiedAt = [DateTimeOffset]::UtcNow.ToString('o'); manifestSha256 = (Get-FileHash (Join-Path $Destination 'sha256.json')).Hash }
}
