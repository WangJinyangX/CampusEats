# Inspect an actual BuildKit COPY result using synthetic files and the project's ignore rules.
$ErrorActionPreference = 'Stop'
$scriptsDir = Split-Path $PSScriptRoot -Parent
$root = Split-Path $scriptsDir -Parent
. (Join-Path $scriptsDir 'secure-files.ps1')
$fixture = Join-Path $root ('.local/docker-context-test-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $fixture | Out-Null
try {
  Copy-Item -LiteralPath (Join-Path $root '.dockerignore') -Destination $fixture
  $excluded = @('.env', '.env.local', '.local/private.txt', '.idea/dataSources.xml', '.git/config',
    'AGENTS.override.md', '.workbuddy/notes.txt', 'campuseats-server/AGENTS.override.md',
    'campuseats-server/.local/uploads/private.txt', 'campuseats-server/.env', 'campuseats-server/.env.test',
    'application-production-local.yml', 'campuseats-server/src/main/resources/application-local.yml',
    'campuseats-server/src/main/resources/application-private.yaml', 'other/application-prod.yml',
    'campuseats-server/target/app.jar', 'frontend/admin/node_modules/package/index.js',
    'frontend/client/dist/app.js', 'deploy/uploads/private.txt', 'deploy/admin/index.html', 'deploy/source-materials/archive.tar.gz', 'frontend/admin/test-results/log')
  $included = @('frontend/shared/dish.svg', 'frontend/shared/vite-demo-image.mts', 'README.md', 'AGENTS.md', 'LICENSE', '.env.example', 'campuseats-server/.env.example', 'campuseats-server/src/main/example.java',
    'campuseats-server/src/main/resources/application.yml', 'campuseats-server/src/main/resources/application-docker.yml',
    'campuseats-server/src/main/resources/application-prod.yml')
  foreach ($relative in @($excluded) + @($included)) {
    $path = Join-Path $fixture $relative
    [void][IO.Directory]::CreateDirectory((Split-Path $path -Parent))
    [IO.File]::WriteAllText($path, 'Synthetic context fixture; contains no credentials.')
  }
  $raw = & docker compose --env-file (Join-Path $root '.env.example') -f (Join-Path $root 'compose.yaml') config --format json
  if ($LASTEXITCODE) { throw 'Cannot resolve Compose build inputs.' }
  $services = ($raw | ConvertFrom-Json -AsHashtable).services
  $dockerfiles = foreach ($name in 'mysql', 'redis', 'server', 'web') {
    $build = $services[$name].build
    if ($build.context -ne $root) { throw "Unexpected context for $name" }
    $recipe = [IO.Path]::GetFullPath($build.dockerfile, $root)
    if (!$recipe.StartsWith($root + [IO.Path]::DirectorySeparatorChar) -or !(Test-Path -LiteralPath $recipe -PathType Leaf)) {
      throw "Invalid recipe for $name"
    }
    [IO.Path]::GetRelativePath($root, $recipe).Replace('\', '/')
  }
  foreach ($dockerfile in $dockerfiles) {
    $path = Join-Path $fixture $dockerfile
    [void][IO.Directory]::CreateDirectory((Split-Path $path -Parent))
    $ignore = Join-Path $root "$dockerfile.dockerignore"
    if (Test-Path -LiteralPath $ignore) { Copy-Item -LiteralPath $ignore -Destination "$path.dockerignore" }
    [IO.File]::WriteAllText($path, "FROM scratch`nCOPY . /`n")
  }
  # The archives live outside their own build context.
  $context = Join-Path $fixture 'input'
  New-Item -ItemType Directory -Path $context | Out-Null
  Get-ChildItem -LiteralPath $fixture -Force | Where-Object Name -NE 'input' | Move-Item -Destination $context
  foreach ($dockerfile in $dockerfiles) {
    $archive = Join-Path $fixture (($dockerfile -replace '/', '-') + '.tar')
    & docker build --file (Join-Path $context $dockerfile) --network=none --progress=plain --output "type=tar,dest=$archive" $context
    if ($LASTEXITCODE -ne 0) { throw "Cannot inspect the real Docker build context: $dockerfile" }
    $entries = @(& tar -tf $archive | ForEach-Object { $_ -replace '^\./', '' })
    if ($LASTEXITCODE -ne 0) { throw 'Cannot read context archive.' }
    foreach ($relative in $excluded) {
      if ($entries -contains $relative) { throw "Private or generated path entered build context: $relative" }
    }
    foreach ($relative in $included) {
      if ($entries -notcontains $relative) { throw "Required source/example missing from build context: $relative" }
    }
  }
  Write-Host 'Real Docker context excludes root/nested secrets, uploads, IDE files and build output; source, licenses and examples remain.'
} finally {
  Move-ProjectFileToRecycleBin -Path $fixture
}
