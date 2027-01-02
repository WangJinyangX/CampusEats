# Original candidate Bake graph, split on the hosted runner: DB pair before Maven, server/web later.
param([Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{40}$')][string]$Revision,[switch]$PrepareFixtureDatabases)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if ($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or
    $env:GITHUB_REPOSITORY -cne 'WangJinyangX/CampusEats' -or $env:GITHUB_SHA -cne $Revision -or
    $env:GITHUB_RUN_ID -notmatch '^[0-9]+$' -or $env:GITHUB_RUN_ATTEMPT -notmatch '^[0-9]+$' -or
    !$env:GITHUB_WORKSPACE -or (Resolve-Path -LiteralPath $env:GITHUB_WORKSPACE).Path -cne $root) {
  throw 'Stage-export builds require the matching ephemeral hosted CI checkout, not a daily environment.'
}
$out = Join-Path $root '.local/build-inputs'
$reports = Join-Path $root '.local/security/stages'
$dbDir = Join-Path $root '.local/security/resolved/maintained-db-fixture-build'
$dbReceipt = Join-Path $dbDir 'built.json'
# One candidate-only builder for both halves; never switch the runner default.
$builder = "campuseats-candidate-$($env:GITHUB_RUN_ID)-$($env:GITHUB_RUN_ATTEMPT)"
$targets = [ordered]@{server='build'; web='build'; mysql='runtime-rpms'; redis='upstream'}
$recipes = [ordered]@{server='campuseats-server/Dockerfile'; web='deploy/docker/web.Dockerfile'; mysql='deploy/docker/mysql.Dockerfile'; redis='deploy/docker/redis.Dockerfile'}
$previousSha = $env:CAMPUS_SOURCE_SHA; $previousRefresh = $env:CAMPUS_RUNTIME_REFRESH; $previousInterpolation=@{}
function CurrentDaemon {
  $id=(& docker info --format '{{.ID}}')-join ''
  if($LASTEXITCODE -ne 0 -or !$id){throw 'Missing current hosted Docker daemon identity.'}
  return $id
}
function VerifyCandidateBuilder {
  $actual=(& docker buildx inspect $builder)-join "`n"
  $namePattern='(?m)^Name:[ \t]+'+[regex]::Escape($builder)+'[ \t]*$'
  if($LASTEXITCODE -ne 0 -or $actual -cnotmatch $namePattern -or $actual -cnotmatch '(?m)^Driver:[ \t]+docker-container[ \t]*$'){throw 'Missing the same candidate docker-container builder.'}
}
function FinalProjection([string]$Name) {
  $raw=(& docker image inspect --format '{{.Id}}|{{.Os}}|{{.Architecture}}|{{json .RootFS.Layers}}|{{index .Config.Labels "org.opencontainers.image.revision"}}' "campuseats-${Name}:v1")-join ''
  $v=$raw.Split('|');if($LASTEXITCODE -ne 0 -or $v.Count -ne 5 -or $v[0] -cnotmatch '^sha256:[a-f0-9]{64}$' -or $v[1] -cne 'linux' -or $v[2] -cne 'amd64' -or $v[4] -cne $Revision){throw 'Unbound current image config/revision/platform.'}
  $diff=@(ConvertFrom-Json -InputObject $v[3]);if(!$diff.Count -or @($diff|Where-Object {$_ -cnotmatch '^sha256:[a-f0-9]{64}$'}).Count){throw 'Missing ordered runtime layer identity.'}
  return [ordered]@{config=$v[0];diffIds=$diff}
}
Push-Location $root
try {
  $daemon=CurrentDaemon
  if($PrepareFixtureDatabases){
    if((Test-Path -LiteralPath $out) -or (Test-Path -LiteralPath $dbDir) -or (Test-Path -LiteralPath .env)){throw 'Early fixture build requires an empty CI candidate scope.'}
    [void][IO.Directory]::CreateDirectory($out);[void][IO.Directory]::CreateDirectory($reports);[void][IO.Directory]::CreateDirectory($dbDir)
    # Only required interpolation from the tracked public example, process-scoped.
    foreach($key in @('MYSQL_PASSWORD','MYSQL_ROOT_PASSWORD','REDIS_PASSWORD','JWT_ADMIN_SECRET','DEMO_ADMIN_PASSWORD')){
      $matching=@(Get-Content -LiteralPath .env.example|Where-Object {$_ -cmatch ('^'+[regex]::Escape($key)+'=.+$')})
      if($matching.Count -ne 1){throw 'Missing public CI example interpolation input.'}
      $previousInterpolation[$key]=[Environment]::GetEnvironmentVariable($key,'Process')
      [Environment]::SetEnvironmentVariable($key,$matching[0].Substring($key.Length+1),'Process')
    }
    $names=@('mysql','redis');$meta=Join-Path $out 'metadata-fixture-db.json';$refresh=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds().ToString()
    foreach($name in $names){$existing=@(& docker image ls --filter "reference=campuseats-${name}:v1" --format '{{.Repository}}:{{.Tag}}');if($LASTEXITCODE -ne 0 -or $existing.Count){throw 'Unexpected pre-existing maintained fixture image; refuse overwrite.'}}
    # The default docker driver cannot produce the original Docker tar stage exporter.
    # Create a dedicated standard container-backed builder once, without --use.
    $created=(& docker buildx create --name $builder --driver docker-container)-join ''
    if($LASTEXITCODE -ne 0 -or $created.Trim() -cne $builder){throw 'Could not create the candidate docker-container builder.'}
    VerifyCandidateBuilder
  }else{
    if(!(Test-Path -LiteralPath $dbReceipt) -or (Test-Path -LiteralPath (Join-Path $reports 'candidate-inputs.json')) -or (Test-Path -LiteralPath (Join-Path $out 'metadata.json'))){throw 'Missing early DB pair or colliding late candidate export.'}
    if($env:CAMPUSEATS_FIXTURE_DB_RECEIPT_SHA256 -cnotmatch '^[a-f0-9]{64}$' -or (Get-FileHash -LiteralPath $dbReceipt -Algorithm SHA256).Hash.ToLowerInvariant() -cne $env:CAMPUSEATS_FIXTURE_DB_RECEIPT_SHA256){throw 'Retained early DB receipt changed.'}
    $early=Get-Content -LiteralPath $dbReceipt -Raw|ConvertFrom-Json
    if($early.format -cne 'campuseats-maintained-db-fixture-pair-v1' -or $early.source -cne $Revision -or $early.run -cne $env:GITHUB_RUN_ID -or $early.attempt -cne $env:GITHUB_RUN_ATTEMPT -or $early.daemon -cne $daemon -or $early.builder -cne $builder -or $early.builderDriver -cne 'docker-container' -or $early.refresh -cnotmatch '^[0-9]+$' -or @($early.images).Count -ne 2 -or $early.bakeSha256 -cne (Get-FileHash -LiteralPath deploy/docker/verified-bake.hcl -Algorithm SHA256).Hash -or $early.composeSha256 -cne (Get-FileHash -LiteralPath compose.yaml -Algorithm SHA256).Hash){throw 'Early DB pair is not the same-source same-run candidate.'}
    foreach($name in @('mysql','redis')){
      $matched=@($early.images|Where-Object {$_.service -ceq $name});if($matched.Count -ne 1){throw 'Missing unique early DB stage receipt.'}
      $row=$matched[0];$current=FinalProjection $name;$archive=Join-Path $out "$name.tar"
      if($row.source -cne $Revision -or $row.stage -cne $targets[$name] -or $row.platform -cne 'linux/amd64' -or $row.recipeSha256 -cne (Get-FileHash -LiteralPath $recipes[$name] -Algorithm SHA256).Hash -or $row.finalConfig -cne $current.config -or (@($row.finalDiffIds)-join ',') -cne (@($current.diffIds)-join ',') -or $row.inputConfig -cnotmatch '^sha256:[a-f0-9]{64}$' -or $row.archiveSha256 -cnotmatch '^[A-Fa-f0-9]{64}$' -or !$row.inputBuild -or !$row.finalBuild -or !(Test-Path -LiteralPath $archive) -or (Get-Item -LiteralPath $archive).Length -ne $row.archiveBytes){throw 'Previously tested DB candidate or stage export changed.'}
      # The original Stages scanner hashes the same archive and verifies its actual config/copy bytes.
    }
    VerifyCandidateBuilder
    $names=@('server','web');$meta=Join-Path $out 'metadata.json';$refresh=$early.refresh
    foreach($name in $names){if(Test-Path -LiteralPath (Join-Path $out "$name.tar")){throw 'Unexpected existing application stage archive.'}}
    & (Join-Path $PSScriptRoot 'scan-build-inputs.ps1') -Scope Parents -Revision $Revision
  }
  $env:CAMPUS_SOURCE_SHA=$Revision;$env:CAMPUS_RUNTIME_REFRESH=$refresh
  $files=@('--file','compose.yaml','--file','deploy/docker/verified-bake.hcl')
  $bakeTargets=@(foreach($name in $names){"input_$name";"verified_$name"})
  $plan=(& docker buildx bake --builder $builder @files --print @bakeTargets)-join "`n"
  if($LASTEXITCODE -ne 0){throw 'Buildx did not resolve the candidate graph.'}
  $nodes=($plan|ConvertFrom-Json -AsHashtable).target
  foreach($name in $names){
    $inputNode=$nodes["input_$name"];$final=$nodes["verified_$name"];$alias=$targets[$name]
    if($inputNode.target -cne $alias -or $final.contexts[$alias] -cne "target:input_$name" -or
       @($inputNode.output).Count -ne 1 -or $inputNode.output[0].type -cne 'docker' -or $inputNode.output[0].dest -cne ".local/build-inputs/$name.tar" -or
       @($final.tags).Count -ne 1 -or $final.tags[0] -cne "campuseats-${name}:v1" -or @($final.output).Count -ne 1 -or $final.output[0].type -cne 'docker' -or
       $inputNode.dockerfile -cne $final.dockerfile -or (Get-FileHash -LiteralPath $final.dockerfile -Algorithm SHA256).Hash -cne (Get-FileHash -LiteralPath $recipes[$name] -Algorithm SHA256).Hash -or $final.platforms[0] -cne 'linux/amd64'){throw "Input or output for $name is not linked to its actual stage."}
  }
  & docker buildx bake --builder $builder @files --pull --metadata-file $meta @bakeTargets
  if($LASTEXITCODE -ne 0){throw 'Build failed; do not use any partial exports.'}
  $built=Get-Content -LiteralPath $meta -Raw|ConvertFrom-Json -AsHashtable
  $summary=@(foreach($name in $names){
    $inputInfo=$built["input_$name"];$finalInfo=$built["verified_$name"];$archive=Join-Path $out "$name.tar";$actual=FinalProjection $name;$finalId=$actual.config
    if($finalId -cne $finalInfo['containerimage.config.digest'] -or $inputInfo['containerimage.config.digest'] -cnotmatch '^sha256:[a-f0-9]{64}$' -or !$inputInfo['buildx.build.ref'] -or !$finalInfo['buildx.build.ref'] -or !(Test-Path -LiteralPath $archive)){throw "Missing same-run image identity or stage export for $name."}
    [ordered]@{service=$name;platform='linux/amd64';stage=$targets[$name];source=$Revision;recipeSha256=(Get-FileHash -LiteralPath $nodes["verified_$name"].dockerfile -Algorithm SHA256).Hash;archiveSha256=(Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash;archiveBytes=(Get-Item -LiteralPath $archive).Length;inputConfig=$inputInfo['containerimage.config.digest'];finalConfig=$finalId;finalDiffIds=$actual.diffIds;inputBuild=$inputInfo['buildx.build.ref'];finalBuild=$finalInfo['buildx.build.ref']}
  })
  if((CurrentDaemon) -cne $daemon){throw 'Docker daemon changed during candidate build.'}
  if($PrepareFixtureDatabases){
    [ordered]@{format='campuseats-maintained-db-fixture-pair-v1';source=$Revision;run=$env:GITHUB_RUN_ID;attempt=$env:GITHUB_RUN_ATTEMPT;daemon=$daemon;builder=$builder;builderDriver='docker-container';refresh=$refresh;bakeSha256=(Get-FileHash -LiteralPath deploy/docker/verified-bake.hcl -Algorithm SHA256).Hash;composeSha256=(Get-FileHash -LiteralPath compose.yaml -Algorithm SHA256).Hash;images=$summary}|ConvertTo-Json -Depth 8|Set-Content -LiteralPath $dbReceipt -Encoding utf8
  }else{
    $combined=@($summary)+@($early.images);$combined|ConvertTo-Json -Depth 8|Set-Content -LiteralPath (Join-Path $reports 'candidate-inputs.json') -Encoding utf8
    & (Join-Path $PSScriptRoot 'scan-build-inputs.ps1') -Scope Stages -Revision $Revision
  }
} finally {
  foreach($key in $previousInterpolation.Keys){[Environment]::SetEnvironmentVariable($key,$previousInterpolation[$key],'Process')}
  $env:CAMPUS_SOURCE_SHA=$previousSha;$env:CAMPUS_RUNTIME_REFRESH=$previousRefresh;Pop-Location
}
