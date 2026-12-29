# Build the four final images from the exact stage objects exported in the same Bake graph.
param([Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{40}$')][string]$Revision)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if ($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or
    $env:GITHUB_REPOSITORY -cne 'WangJinyangX/CampusEats' -or $env:GITHUB_SHA -cne $Revision -or
    !$env:GITHUB_WORKSPACE -or (Resolve-Path -LiteralPath $env:GITHUB_WORKSPACE).Path -cne $root) {
  throw 'Stage-export builds require the matching ephemeral hosted CI checkout, not a daily environment.'
}
$out = Join-Path $root '.local/build-inputs'
if (Test-Path -LiteralPath $out) { throw 'An input export already exists. Do not overwrite candidate evidence.' }
[void][IO.Directory]::CreateDirectory($out)
$reports = Join-Path $root '.local/security/stages'
[void][IO.Directory]::CreateDirectory($reports)
$previousSha = $env:CAMPUS_SOURCE_SHA
$previousRefresh = $env:CAMPUS_RUNTIME_REFRESH
Push-Location $root
try {
  & (Join-Path $PSScriptRoot 'scan-build-inputs.ps1') -Scope Parents -Revision $Revision
  $env:CAMPUS_SOURCE_SHA = $Revision
  $env:CAMPUS_RUNTIME_REFRESH = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds().ToString()
  $files = @('--file', 'compose.yaml', '--file', 'deploy/docker/verified-bake.hcl')
  $plan = (& docker buildx bake @files --print campus_verified) -join "`n"
  if ($LASTEXITCODE -ne 0) { throw 'Buildx did not resolve the candidate graph.' }
  $nodes = ($plan | ConvertFrom-Json -AsHashtable).target
  $targets = [ordered]@{server='build'; web='build'; mysql='runtime-rpms'; redis='upstream'}
  foreach ($name in $targets.Keys) {
    $inputNode = $nodes["input_$name"]; $final = $nodes["verified_$name"]; $alias = $targets[$name]
    if ($inputNode.target -cne $alias -or $final.contexts[$alias] -cne "target:input_$name" -or
        @($inputNode.output).Count -ne 1 -or $inputNode.output[0].type -cne 'docker' -or
        $inputNode.output[0].dest -cne ".local/build-inputs/$name.tar" -or
        @($final.tags).Count -ne 1 -or $final.tags[0] -cne "campuseats-${name}:v1" -or
        @($final.output).Count -ne 1 -or $final.output[0].type -cne 'docker' -or
        $inputNode.dockerfile -cne $final.dockerfile -or $final.platforms[0] -cne 'linux/amd64') {
      throw "Input or output for $name is not linked to its actual stage."
    }
  }
  $meta = Join-Path $out 'metadata.json'
  & docker buildx bake @files --pull --metadata-file $meta campus_verified
  if ($LASTEXITCODE -ne 0) { throw 'Build failed; do not use any partial exports.' }
  $built = Get-Content -LiteralPath $meta -Raw | ConvertFrom-Json -AsHashtable
  $summary = foreach ($name in $targets.Keys) {
    $inputInfo = $built["input_$name"]; $finalInfo = $built["verified_$name"]
    $archive = Join-Path $out "$name.tar"
    $finalId = (& docker image inspect --format '{{.Id}}' "campuseats-${name}:v1") -join ''
    if ($LASTEXITCODE -ne 0 -or $finalId -cnotmatch '^sha256:[a-f0-9]{64}$' -or
        $finalId -cne $finalInfo['containerimage.config.digest'] -or
        $inputInfo['containerimage.config.digest'] -cnotmatch '^sha256:[a-f0-9]{64}$' -or
        !$inputInfo['buildx.build.ref'] -or !$finalInfo['buildx.build.ref'] -or !(Test-Path -LiteralPath $archive)) {
      throw "Missing same-run image identity or stage export for $name."
    }
    [ordered]@{service=$name; platform='linux/amd64'; stage=$targets[$name]; source=$Revision;
      recipeSha256=(Get-FileHash -LiteralPath $nodes["verified_$name"].dockerfile -Algorithm SHA256).Hash;
      archiveSha256=(Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash;
      inputConfig=$inputInfo['containerimage.config.digest']; finalConfig=$finalId;
      inputBuild=$inputInfo['buildx.build.ref']; finalBuild=$finalInfo['buildx.build.ref']}
  }
  $summary | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $reports 'candidate-inputs.json') -Encoding utf8
  & (Join-Path $PSScriptRoot 'scan-build-inputs.ps1') -Scope Stages -Revision $Revision
} finally {
  $env:CAMPUS_SOURCE_SHA = $previousSha
  $env:CAMPUS_RUNTIME_REFRESH = $previousRefresh
  Pop-Location
}
