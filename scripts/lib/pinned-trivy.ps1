# Shared by runtime and stage audits. Verifies the pinned archive or caller-supplied test executable.
function Get-PinnedProjectTrivy([string]$taskRoot, [string]$TrivyExecutable = '') {
  $version = '0.76.0'
  if (!$TrivyExecutable) {
    if ([Runtime.InteropServices.RuntimeInformation]::OSArchitecture -ne [Runtime.InteropServices.Architecture]::X64) {
      throw 'Pinned Trivy bootstrap supports x64 Windows/Linux only; provide a verified executable on other platforms.'
    }
    $tools = Join-Path $taskRoot ('.local/tools/trivy/' + $version + $(if ($IsWindows) {
          '-windows'
        } else {
          '-linux'
        }))
    [void][IO.Directory]::CreateDirectory($tools)
    $asset = if ($IsWindows) {
      "trivy_${version}_windows-64bit.zip"
    } elseif ($IsLinux) {
      "trivy_${version}_Linux-64bit.tar.gz"
    } else {
      throw 'Provide a verified Trivy executable on this platform.'
    }
    $expected = if ($IsWindows) {
      '7b4762a5a5326cb4b83dfd2bb5d9aaf15a1ed867c75cad7dd8b38840a28e7be6'
    } else {
      'e24b1c51293c1b15e4ba8d45bbc7891ba053f90278ec2698f3562c993e145fe7'
    }
    $archive = Join-Path $tools $asset
    # Always verify the pinned archive before extracting, including cached installations.
    Receive-PinnedToolArchive -Uri "https://github.com/aquasecurity/trivy/releases/download/v$version/${asset}?download=1" -Path $archive -ExpectedSha256 $expected | Out-Null
    if ($IsWindows) {
      Expand-Archive -LiteralPath $archive -DestinationPath $tools -Force
      $TrivyExecutable = Join-Path $tools 'trivy.exe'
    }
    else {
      & tar -xzf $archive -C $tools trivy
      if ($LASTEXITCODE -ne 0) {
        throw 'Cannot extract pinned Trivy.'
      }
      $TrivyExecutable = Join-Path $tools 'trivy'
    }
  }
  $detected = & $TrivyExecutable --version 2>&1
  if ($LASTEXITCODE -ne 0 -or ($detected -join "`n") -notmatch ('(?m)^Version:\s*' + [regex]::Escape($version) + '\s*$')) {
    throw 'The scanner must be the pinned Trivy version.'
  }
  return $TrivyExecutable
}
