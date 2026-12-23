# Actual native stream transfer under a non-UTF8 console, with SQL text and binary/large fixtures.
$ErrorActionPreference = 'Stop'
$scriptsDir = Split-Path $PSScriptRoot -Parent
$root = Split-Path $scriptsDir -Parent
. (Join-Path $scriptsDir 'secure-files.ps1')
. (Join-Path $scriptsDir 'lib/native-file-transfer.ps1')
$fixture = New-SecureDirectory -Path (Join-Path $root ('.local/native-file-transfer-test-' + [guid]::NewGuid().ToString('N')))
$previousEncoding = [Console]::OutputEncoding
try {
  [Text.Encoding]::RegisterProvider([Text.CodePagesEncodingProvider]::Instance)
  [Console]::OutputEncoding = [Text.Encoding]::GetEncoding(936)
  $expected = Join-Path $fixture 'expected.sql'
  $captured = Join-Path $fixture 'captured.sql'
  $restored = Join-Path $fixture 'restored.sql'
  # Include UTF-8 schema/content, CRLF and LF, arbitrary bytes including NUL, and a non-block-aligned tail.
  $prefix = [Text.Encoding]::UTF8.GetBytes("CREATE TABLE demo (name text COMMENT '校园餐品');`r`nINSERT INTO demo VALUES ('退款🍜');`n")
  $block = [byte[]]::new(65536)
  for ($i = 0; $i -lt 256; $i++) { $block[$i] = [byte]$i }
  $file = [IO.File]::Create($expected)
  try {
    $file.Write($prefix, 0, $prefix.Length)
    for ($i = 0; $i -lt 128; $i++) { $file.Write($block, 0, $block.Length) }
    $file.Write($block, 0, 7)
  } finally { $file.Dispose() }
  # PowerShell location can differ from the native process directory (for example, backup invoked elsewhere).
  Push-Location $fixture
  try {
    if ((Get-Location).ProviderPath -eq [Environment]::CurrentDirectory) {
      throw 'Native working-directory fixture did not isolate the PowerShell location.'
    }
    Write-SecureTextFile -Path $captured -Content ''
    Invoke-NativeFileTransfer -Executable 'node' -OutputFile $captured -Arguments @('-e', 'require("node:fs").createReadStream("expected.sql").pipe(process.stdout)')
    Invoke-NativeFileTransfer -Executable 'node' -InputFile $captured -Arguments @('-e', 'process.stdin.pipe(require("node:fs").createWriteStream("restored.sql"))')
  } finally { Pop-Location }
  $expectedHash = (Get-FileHash -LiteralPath $expected -Algorithm SHA256).Hash
  foreach ($file in @($captured, $restored)) {
    if ((Get-Item -LiteralPath $file).Length -ne (Get-Item -LiteralPath $expected).Length -or (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -cne $expectedHash) {
      throw 'Native raw transfer changed fixture bytes.'
    }
  }
  $failed = $false
  try { Invoke-NativeFileTransfer -Executable 'node' -InputFile $captured -Arguments @('-e', 'process.exit(2)') } catch { $failed = $true }
  if (!$failed) { throw 'Failed child process was accepted.' }
  $timedOut = $false
  try { Invoke-NativeFileTransfer -Executable 'node' -InputFile $captured -Arguments @('-e', 'setTimeout(()=>{},10000)') -TimeoutMilliseconds 150 } catch { $timedOut = $true }
  if (!$timedOut) { throw 'Blocked native input ignored its deadline.' }
  $invalidLocation = $false
  Push-Location Env:
  try {
    try { Invoke-NativeFileTransfer -Executable 'node' -InputFile $captured -Arguments @('-e', 'process.exit(0)') }
    catch { $invalidLocation = $_.Exception.Message -eq 'Native file transfer requires an existing filesystem working directory.' }
  } finally { Pop-Location }
  if (!$invalidLocation) { throw 'Non-filesystem location was not rejected explicitly.' }
  Write-Host 'Native file transfer: relative native paths after Push-Location, non-filesystem rejection, non-UTF8 console, Unicode SQL, 8MiB+ binary tail, exact length/SHA-256, child failure and deadline passed.'
} finally {
  [Console]::OutputEncoding = $previousEncoding
  Move-ProjectFileToRecycleBin -Path $fixture
}
