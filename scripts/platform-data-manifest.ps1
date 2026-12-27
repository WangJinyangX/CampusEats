param([string]$ProjectName = 'campuseats-v1', [Parameter(Mandatory = $true)][string]$OutputPath, [string]$CompareManifest, [string]$EnvFile = '.env')
$ErrorActionPreference = 'Stop'
$taskRoot = Split-Path $PSScriptRoot -Parent
$resolved = [IO.Path]::GetFullPath($OutputPath)
$localRoot = [IO.Path]::GetFullPath((Join-Path $taskRoot '.local')) + [IO.Path]::DirectorySeparatorChar
if (!$resolved.StartsWith($localRoot)) {
  throw 'Manifest must be kept in the workspace .local directory.'
}
. (Join-Path $PSScriptRoot 'secure-files.ps1')
$before = $null
if ($CompareManifest) {
  $before = Get-Content -LiteralPath $CompareManifest -Raw | ConvertFrom-Json -AsHashtable
  if ($before.schemaVersion -ne 2 -or !$before.tables) {
    throw 'Capture a new v2 manifest before comparing an upgrade; legacy manifests are never guessed.'
  }
}
function Read-ManifestSql([string]$Sql) {
  $Sql | docker compose --env-file $EnvFile -p $ProjectName exec -T mysql sh -c 'MYSQL_PWD="$MYSQL_PASSWORD" mysql --default-character-set=utf8mb4 -B --quick --raw -u campus sky_take_out -N'
  if ($LASTEXITCODE -ne 0) { throw 'Historical database fingerprint query failed.' }
}
function Get-ManifestExpression([string[]]$Columns) {
  $parts = @(foreach ($column in $Columns) {
      if ($column -notmatch '^[a-zA-Z0-9_]+$') { throw 'Invalid column inventory.' }
      "IF(``$column`` IS NULL,'N',CONCAT('V',HEX(CAST(``$column`` AS BINARY))))"
    })
  return 'CONCAT_WS('':'' ,' + ($parts -join ',') + ')'
}
$result = [ordered]@{schemaVersion = 2; project = $ProjectName; tables = [ordered]@{} }
Push-Location $taskRoot
try {
  [string[]]$tables = if ($before) { @($before.tables.Keys) } else { @(Read-ManifestSql 'SHOW TABLES;') }
  if (!$tables) { throw 'Missing table inventory.' }
  if (!$before) {
    $metadata = @"
SELECT c.TABLE_NAME,c.COLUMN_NAME,COALESCE(k.ORDINAL_POSITION,0)
FROM information_schema.COLUMNS c LEFT JOIN information_schema.KEY_COLUMN_USAGE k
  ON k.TABLE_SCHEMA=c.TABLE_SCHEMA AND k.TABLE_NAME=c.TABLE_NAME AND k.COLUMN_NAME=c.COLUMN_NAME
  AND k.CONSTRAINT_NAME='PRIMARY'
WHERE c.TABLE_SCHEMA=DATABASE() ORDER BY c.TABLE_NAME,c.ORDINAL_POSITION;
"@
    $fields = @(Read-ManifestSql $metadata | ForEach-Object {
        $parts = $_ -split "`t"
        if ($parts.Count -ne 3) { throw 'Invalid column metadata.' }
        [pscustomobject]@{table = $parts[0]; column = $parts[1]; position = [int]$parts[2]}
      })
  }
  $queries = foreach ($table in $tables) {
    if ($table -notmatch '^[a-zA-Z0-9_]+$') { throw 'Invalid table inventory.' }
    if ($before) {
      $columns = @($before.tables[$table].columns)
      $primary = @($before.tables[$table].primaryKey)
    } else {
      $fieldsForTable = @($fields | Where-Object table -CEQ $table)
      $columns = @($fieldsForTable.column)
      $primary = @($fieldsForTable | Where-Object position -GT 0 | Sort-Object position | ForEach-Object { $_.column })
    }
    if (!$columns.Count -or !$primary.Count) {
      throw 'Historical fingerprint requires explicit columns and a primary key.'
    }
    $keyExpression = Get-ManifestExpression $primary
    $rowExpression = Get-ManifestExpression $columns
    $result.tables[$table] = [ordered]@{columns = $columns; primaryKey = $primary}
    "SELECT '$table'; SELECT $keyExpression,SHA2($rowExpression,256) FROM ``$table``;"
  }
  # One consistent read, buffering only a single table. Markers include empty tables.
  $sql = "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ; START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY;`n" + ($queries -join "`n") + "`nCOMMIT;"
  $index = 0
  $rows = [Collections.Generic.List[string]]::new()
  function Complete-Table([string]$table) {
    $columns = $result.tables[$table].columns
    $primary = $result.tables[$table].primaryKey
    $expected = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    if ($before) {
      foreach ($key in @($before.tables[$table]['keys'])) {
        [void]$expected.Add([string]$key)
      }
    }
    $keys = [Collections.Generic.List[string]]::new()
    $fingerprints = [Collections.Generic.List[string]]::new()
    $newRows = 0
    foreach ($row in $rows) {
      $fields = ([string]$row) -split "`t", 2
      if ($fields.Count -ne 2 -or $fields[0] -notmatch '^[NV0-9A-F:]+$' -or $fields[1] -notmatch '^[a-f0-9]{64}$') {
        throw 'Invalid fingerprint result.'
      }
      if ($before -and !$expected.Contains($fields[0])) {
        $newRows++
        continue
      }
      $keys.Add($fields[0])
      $fingerprints.Add($fields[0] + ':' + $fields[1])
    }
    $keys.Sort([StringComparer]::Ordinal)
    $fingerprints.Sort([StringComparer]::Ordinal)
    $hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes(($fingerprints -join "`n"))))
    $result.tables[$table] = [ordered]@{columns = $columns; primaryKey = $primary; keys = @($keys.ToArray()); rows = $keys.Count; newRows = $newRows; sha256 = $hash }
    if ($before -and ($hash -cne $before.tables[$table].sha256 -or $keys.Count -ne @($before.tables[$table]['keys']).Count)) {
      throw "Historical source fields changed or disappeared in $table"
    }
  }
  Read-ManifestSql $sql | ForEach-Object {
    if ($_.Contains("`t")) {
      if (!$index) { throw 'Missing fingerprint table marker.' }
      $rows.Add($_)
    } else {
      if ($index -ge $tables.Count -or $_ -cne $tables[$index]) { throw 'Unexpected fingerprint table marker.' }
      if ($index) { Complete-Table $tables[$index - 1] }
      $rows.Clear()
      $index++
    }
  }
  if ($index -ne $tables.Count) { throw 'Incomplete fingerprint results.' }
  Complete-Table $tables[$index - 1]
  Write-SecureTextFile -Path $resolved -Content ($result | ConvertTo-Json -Depth 8)
  Write-Host "Historical original-column fingerprints verified for $($tables.Count) tables: $resolved"
} finally { Pop-Location }
