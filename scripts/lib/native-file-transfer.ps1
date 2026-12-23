# Stream a local file through native stdin/stdout without a PowerShell text pipeline.
# Never include native output or arguments in errors: SQL and stderr may contain private data.
function Invoke-NativeFileTransfer {
  [CmdletBinding(DefaultParameterSetName = 'Capture')]
  param(
    [Parameter(Mandatory)][string[]]$Arguments,
    [Parameter(Mandatory, ParameterSetName = 'Capture')][string]$OutputFile,
    [Parameter(Mandatory, ParameterSetName = 'Send')][string]$InputFile,
    [string]$Executable = 'docker',
    [int]$TimeoutMilliseconds = 1800000
  )
  $capture = $PSCmdlet.ParameterSetName -eq 'Capture'
  $start = [Diagnostics.ProcessStartInfo]::new()
  $start.FileName = $Executable
  # ProcessStartInfo inherits the .NET directory, not PowerShell's Push-Location.
  $location = Get-Location
  if ($location.Provider.Name -ne 'FileSystem' -or !(Test-Path -LiteralPath $location.ProviderPath -PathType Container)) {
    throw 'Native file transfer requires an existing filesystem working directory.'
  }
  $start.WorkingDirectory = $location.ProviderPath
  $start.UseShellExecute = $false
  $start.CreateNoWindow = $true
  $start.RedirectStandardInput = $true
  $start.RedirectStandardOutput = $true
  $start.RedirectStandardError = $true
  foreach ($argument in $Arguments) { $start.ArgumentList.Add($argument) }
  $process = [Diagnostics.Process]::new()
  $process.StartInfo = $start
  $stream = $null
  $started = $false
  $deadline = [Diagnostics.Stopwatch]::StartNew()
  try {
    $stream = if ($capture) { [IO.File]::Open($OutputFile, [IO.FileMode]::Open, [IO.FileAccess]::Write, [IO.FileShare]::None) }
              else { [IO.File]::OpenRead($InputFile) }
    if ($capture) { $stream.SetLength(0) }
    if (!$process.Start()) { throw 'Native process failed to start.' }
    $started = $true
    $stderr = $process.StandardError.BaseStream.CopyToAsync([IO.Stream]::Null)
    if ($capture) {
      $process.StandardInput.BaseStream.Close()
      $stdout = $process.StandardOutput.BaseStream.CopyToAsync($stream)
    } else {
      $stdout = $process.StandardOutput.BaseStream.CopyToAsync([IO.Stream]::Null)
      $stdin = $stream.CopyToAsync($process.StandardInput.BaseStream)
      $remaining = [Math]::Max(0, $TimeoutMilliseconds - [int]$deadline.ElapsedMilliseconds)
      if (!$stdin.Wait($remaining)) { throw 'Native file transfer timed out.' }
      [void]$stdin.GetAwaiter().GetResult()
      $process.StandardInput.BaseStream.Close()
    }
    $remaining = [Math]::Max(0, $TimeoutMilliseconds - [int]$deadline.ElapsedMilliseconds)
    if (!$process.WaitForExit($remaining)) { throw 'Native file transfer timed out.' }
    $remaining = [Math]::Max(0, $TimeoutMilliseconds - [int]$deadline.ElapsedMilliseconds)
    if (![Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($stdout, $stderr), $remaining)) {
      throw 'Native file transfer timed out.'
    }
    if ($process.ExitCode -ne 0) { throw 'Native process failed.' }
    if ($capture) { $stream.Flush() }
  } catch {
    if ($started -and !$process.HasExited) { try { $process.Kill($true) } catch {} }
    throw 'Native file transfer failed or exceeded its deadline; no data was printed.'
  } finally {
    $process.Dispose()
    if ($stream) { $stream.Dispose() }
  }
}
