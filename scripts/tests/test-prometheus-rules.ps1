$ErrorActionPreference = 'Stop'
# The original adjacent Verify step scans exactly this tested local helper, not the legacy upstream default.
$env:CAMPUS_MONITORING_RULES_IMAGE_ID = $null
$env:CAMPUS_MONITORING_RULES_MANIFEST_SHA256 = $null
$root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$support = & (Join-Path $root 'scripts/load-verified-monitoring-support.ps1')
$image = $support.ImageId
if ($image -cnotmatch '^sha256:[a-f0-9]{64}$') { throw 'Maintained monitoring image must have verified local identity.' }
$rules = Join-Path $root 'deploy/production/monitoring'
$dockerArgs = @('run', '--rm', '--pull', 'never', '--network', 'none', '--tmpfs', '/tmp:rw,nosuid,nodev,noexec,size=512m,mode=1777', '--env', 'TMPDIR=/tmp', '--mount', "type=bind,src=$rules,dst=/rules,readonly", '--workdir', '/rules', '--entrypoint', '/bin/promtool', $image)
& docker @dockerArgs check rules alerts.yml
if ($LASTEXITCODE -ne 0) { throw 'Prometheus rules failed validation.' }
& docker @dockerArgs test rules alerts.test.yml
if ($LASTEXITCODE -ne 0) { throw 'Prometheus rule behavior regression failed.' }
$env:CAMPUS_MONITORING_RULES_IMAGE_ID = $image
$env:CAMPUS_MONITORING_RULES_MANIFEST_SHA256 = $support.ManifestSha256
