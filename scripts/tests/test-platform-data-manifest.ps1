$ErrorActionPreference = 'Stop'
$scriptsDir = Split-Path $PSScriptRoot -Parent
. (Join-Path $scriptsDir 'secure-files.ps1')
$root = Split-Path $scriptsDir -Parent
$fixture = New-SecureDirectory -Path (Join-Path $root ('.local/data-manifest-test-' + [guid]::NewGuid().ToString('N')))
try {
$global:manifestFixtureCase = 'baseline'
function global:docker {
  $global:LASTEXITCODE = 0
  $sql = $input | Out-String
  if ($sql -like '*SHOW TABLES*' -and $global:manifestFixtureCase -eq 'single') { return 'example' }
  if ($sql -like '*SHOW TABLES*') { return @('example', 'empty_table') }
  if ($sql -like '*information_schema.COLUMNS*') { return @("example`tid`t1", "example`tvalue`t0", "empty_table`ta`t2", "empty_table`tb`t1") }
  if ($sql -notlike '*SHA2(CONCAT_WS*' -or $sql -notlike "*IS NULL,'N',CONCAT('V',HEX(CAST*" -or $sql -like '*extra_column*') {
    throw 'Original columns were not encoded safely.'
  }
  'example'
  $first = if ($global:manifestFixtureCase -eq 'changed') { 'c' * 64 } else { 'a' * 64 }
  "V31`t$first"
  if ($global:manifestFixtureCase -ne 'missing') { "V32`t$('b'*64)" }
  if ($global:manifestFixtureCase -eq 'additive') { "V33`t$('d'*64)" }
  if ($global:manifestFixtureCase -notin 'truncated', 'single') { 'empty_table' }
}
try {
  $before = Join-Path $fixture 'before.json'
  & (Join-Path $scriptsDir 'platform-data-manifest.ps1') -ProjectName 'campuseats-manifest-fixture' -OutputPath $before
  $global:manifestFixtureCase = 'additive'
  $after = Join-Path $fixture 'after.json'
  & (Join-Path $scriptsDir 'platform-data-manifest.ps1') -ProjectName 'campuseats-manifest-fixture' -OutputPath $after -CompareManifest $before
  $record = Get-Content -LiteralPath $after -Raw | ConvertFrom-Json
  if ($record.tables.example.rows -ne 2 -or $record.tables.example.newRows -ne 1) {
    throw 'Added rows were not separated from original data.'
  }
  if ($record.tables.empty_table.rows -ne 0 -or ($record.tables.empty_table.primaryKey -join ',') -cne 'b,a') {
    throw 'Empty tables and composite key order must survive capture.'
  }
  foreach ($case in @('changed', 'missing', 'truncated')) {
    $global:manifestFixtureCase = $case
    $rejected = $false
    try {
      & (Join-Path $scriptsDir 'platform-data-manifest.ps1') -ProjectName 'campuseats-manifest-fixture' -OutputPath (Join-Path $fixture ($case + '.json')) -CompareManifest $before
    } catch {
      $rejected = $true
    }
    if (!$rejected) { throw 'Historical mutation was accepted.' }
  }
  $global:manifestFixtureCase = 'single'
  & (Join-Path $scriptsDir 'platform-data-manifest.ps1') -ProjectName 'campuseats-manifest-fixture' -OutputPath $before
  & (Join-Path $scriptsDir 'platform-data-manifest.ps1') -ProjectName 'campuseats-manifest-fixture' -OutputPath $after -CompareManifest $before
  $single = Get-Content $after -Raw | ConvertFrom-Json -AsHashtable
  if ($single.tables.Count -ne 1 -or $single.tables.example.rows -ne 2) { throw 'Single table was not preserved.' }
  Write-Host 'Historical fingerprint: all original columns, additive rows, changed values and deleted rows passed.'
} finally {
  Remove-Item Function:\docker -ErrorAction SilentlyContinue
  Remove-Variable manifestFixtureCase -Scope Global -ErrorAction SilentlyContinue
}
} finally {
  Move-ProjectFileToRecycleBin -Path $fixture
}
