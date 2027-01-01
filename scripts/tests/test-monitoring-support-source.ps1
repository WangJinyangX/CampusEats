# Pure source/manifest/archive/identity checks only. No network or Docker executable.
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
. (Join-Path $root 'scripts/lib/monitoring-support.ps1')
$script:passed = 0
function Check($name,[scriptblock]$body) { & $body; $script:passed++; Write-Host ('PASS '+$name) }
function Reject($name,[scriptblock]$body) { $bad=$false; try { & $body | Out-Null } catch { $bad=$true }; if (!$bad) { throw ('Expected rejection: '+$name) }; $script:passed++; Write-Host ('PASS reject '+$name) }
function C($o) { $o | ConvertTo-Json -Depth 40 -Compress | ConvertFrom-Json -Depth 50 }
function Bytes($o) { [Text.UTF8Encoding]::new($false).GetBytes(($o | ConvertTo-Json -Depth 50 -Compress)) }
function Digest([byte[]]$b) { 'sha256:' + [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($b)).ToLowerInvariant() }
# Values below are synthetic in-memory fixture pins only, never actual publication or installer settings.
$m = C ([ordered]@{
 schema='campuseats-maintained-prometheus-support/v1';enabled=$true;repository='WangJinyangX/CampusEats';releaseTag='monitoring-support-prometheus-3.13.7-r1'
 source=@{supportReleaseCommit='38f2755d07fb483dca90d0cc96658d5253dd21e0';supportReleaseId=506447294;campusInputCommit=('a'*40);upstreamPrometheusCommit=('b'*40);officialMaintenanceCommit=('c'*40);sourceFirstPublicReadbackVerified=$true;assets=@(@{name='fixture-source.zip';bytes=123;sha256=('1'*64)})}
 archive=@{assetName='fixture-image.tar';bytes=12345;sha256=('2'*64);format='docker-save-legacy';archiveTag='campuseats-prometheus-monitoring-maintained:3.13.7-r1'}
 image=@{engineId=('sha256:'+('3'*64));configDigest=('sha256:'+('3'*64));rootDigest=$null;platformManifestDigest=$null;diffIds=@(('sha256:'+('4'*64)),('sha256:'+('5'*64)),('sha256:'+('6'*64)));os='linux';architecture='amd64'}
})
$disabled = Get-Content -LiteralPath (Join-Path $root 'deploy/production/monitoring/maintained-prometheus-support.json') -Raw | ConvertFrom-Json
Reject disabled-template {Assert-SupportManifest $disabled}
Check manifest-shape {Assert-SupportManifest $m}
Reject false-source-first {$x=C $m;$x.source.sourceFirstPublicReadbackVerified=$false;Assert-SupportManifest $x}
Reject no-provenance {$x=C $m;$x.source.assets=@();Assert-SupportManifest $x}
Reject wrong-repo {$x=C $m;$x.repository='unrelated/example';Assert-SupportManifest $x}
Reject wrong-tag {$x=C $m;$x.releaseTag='v1.2.3';Assert-SupportManifest $x}
Reject unsafe-asset {$x=C $m;$x.archive.assetName='../fixture.tar';Assert-SupportManifest $x}
Reject sha-missing {$x=C $m;$x.archive.sha256=$null;Assert-SupportManifest $x}
Reject archive-size-overbound {$x=C $m;$x.archive.bytes=[long](640MB+1);Assert-SupportManifest $x}
Reject bad-tag {$x=C $m;$x.archive.archiveTag='unrelated:latest';Assert-SupportManifest $x}
Reject old-private-nonce-transport {$x=C $m;$x.archive.archiveTag=('campuseats-prometheus-monitoring-maintained:3.13.7-dot7-'+('d'*32));Assert-SupportManifest $x}
Reject unbound-support-release {$x=C $m;$x.releaseTag='monitoring-support-prometheus-3.13.7-r2';Assert-SupportManifest $x}
Reject wrong-source-ref-commit {$x=C $m;$x.source.supportReleaseCommit=('a'*40);Assert-SupportManifest $x}
Reject wrong-source-release-id {$x=C $m;$x.source.supportReleaseId=1;Assert-SupportManifest $x}
Reject false-manifest-digest-legacy {$x=C $m;$x.image.rootDigest='sha256:'+('7'*64);Assert-SupportManifest $x}
Check official-exact-uri {if ((Get-SupportAssetUri $m).AbsoluteUri -cne 'https://github.com/WangJinyangX/CampusEats/releases/download/monitoring-support-prometheus-3.13.7-r1/fixture-image.tar') { throw 'unexpected URI' }}
Check official-cdn-only {Assert-SupportRedirectUri ([uri]'https://release-assets.githubusercontent.com/fixture')}
Reject redirect-userinfo {Assert-SupportRedirectUri ([uri]'https://user@release-assets.githubusercontent.com/fixture')}
Reject redirect-http {Assert-SupportRedirectUri ([uri]'http://release-assets.githubusercontent.com/fixture')}
Reject redirect-unrelated {Assert-SupportRedirectUri ([uri]'https://release-assets.githubusercontent.com.example.invalid/fixture')}
$cfg = C @{User='nobody';WorkingDir='/prometheus';Entrypoint=@('/bin/prometheus');Cmd=@('--config.file=/etc/prometheus/prometheus.yml','--storage.tsdb.path=/prometheus');ExposedPorts=@{'9090/tcp'=@{}};Volumes=@{'/prometheus'=@{}};Labels=@{'io.campuseats.monitoring.role'='optional-maintained-prometheus';'io.campuseats.monitoring.official-tracing-commit'=$m.source.officialMaintenanceCommit}}
$actual = C @{Id=$m.image.engineId;Os='linux';Architecture='amd64';RootFS=@{Type='layers';Layers=$m.image.diffIds};Config=$cfg}
Check actual-exact-identity {if ((Assert-SupportLoadedProjection $actual $m) -cne $m.image.engineId){throw 'bad result'}}
Reject wrong-id {$x=C $actual;$x.Id='sha256:'+('9'*64);Assert-SupportLoadedProjection $x $m}
Reject wrong-diff-order {$x=C $actual;$x.RootFS.Layers=@($x.RootFS.Layers[1],$x.RootFS.Layers[0],$x.RootFS.Layers[2]);Assert-SupportLoadedProjection $x $m}
Reject wrong-source-label {$x=C $actual;$x.Config.Labels.'io.campuseats.monitoring.official-tracing-commit'=('9'*40);Assert-SupportLoadedProjection $x $m}
Reject wrong-runtime-entrypoint {$x=C $actual;$x.Config.Entrypoint=@('/bin/other');Assert-SupportLoadedProjection $x $m}
# Mock only the PowerShell native-call boundary; no real Docker executable invocation.
function docker {
  $global:LASTEXITCODE=0
  $global:fixtureProjection
}
$global:fixtureProjection = @(
  (ConvertTo-Json -InputObject $actual.Id -Compress),
  (ConvertTo-Json -InputObject $actual.Os -Compress),
  (ConvertTo-Json -InputObject $actual.Architecture -Compress),
  (ConvertTo-Json -InputObject $actual.RootFS.Type -Compress),
  (ConvertTo-Json -InputObject @($actual.RootFS.Layers) -Compress),
  (ConvertTo-Json -InputObject $cfg.User -Compress),
  (ConvertTo-Json -InputObject $cfg.WorkingDir -Compress),
  (ConvertTo-Json -InputObject @($cfg.Entrypoint) -Compress),
  (ConvertTo-Json -InputObject @($cfg.Cmd) -Compress),
  (ConvertTo-Json -InputObject $cfg.ExposedPorts -Compress),
  (ConvertTo-Json -InputObject $cfg.Volumes -Compress),
  (ConvertTo-Json -InputObject $cfg.Labels.'io.campuseats.monitoring.role' -Compress),
  (ConvertTo-Json -InputObject $cfg.Labels.'io.campuseats.monitoring.official-tracing-commit' -Compress)
) -join '|'
Check native-projection-mock {if ((Find-SupportLocalImage $actual.Id $m) -cne $actual.Id){throw 'bad mock result'}}
function Tar([System.Collections.IDictionary]$entries) {
 $mem=[IO.MemoryStream]::new();$writer=[System.Formats.Tar.TarWriter]::new($mem,[System.Formats.Tar.TarEntryFormat]::Pax,$true)
 try { foreach($key in $entries.Keys) {
   $entry=[System.Formats.Tar.PaxTarEntry]::new([System.Formats.Tar.TarEntryType]::RegularFile,[string]$key)
   $entry.DataStream=[IO.MemoryStream]::new([byte[]]$entries[$key],$false)
   $writer.WriteEntry($entry);$entry.DataStream.Dispose()
 }} finally {$writer.Dispose()}
 $mem.Position=0;return ,$mem
}
$configBytes=Bytes @{os='linux';architecture='amd64';rootfs=@{type='layers';diff_ids=@($m.image.diffIds)};config=$cfg}
$legacy=C $m;$legacy.image.configDigest=Digest $configBytes;$legacy.image.engineId=$legacy.image.configDigest
$confName=$legacy.image.configDigest.Substring(7)+'.json'
$layers=@('first/layer.tar','second/layer.tar','third/layer.tar')
$entryMap=[ordered]@{}
foreach ($x in $layers) { $entryMap[$x]=[byte[]]@(1,2,3) }
$entryMap[$confName]=$configBytes
$entryMap['manifest.json']=Bytes (,@{Config=$confName;RepoTags=@($legacy.archive.archiveTag);Layers=$layers})
Check legacy-archive-metadata {$t=Tar $entryMap;try{Read-SupportArchiveMetadata $t $legacy}finally{$t.Dispose()}}
Check legacy-canonical-qualified-exact-tag {$copy=[ordered]@{};foreach($x in $entryMap.Keys){$copy[$x]=$entryMap[$x]};$copy['manifest.json']=Bytes (,@{Config=$confName;RepoTags=@(('docker.io/library/'+$legacy.archive.archiveTag));Layers=$layers});$t=Tar $copy;try{Read-SupportArchiveMetadata $t $legacy}finally{$t.Dispose()}}
Reject legacy-unrelated-qualified-tag {$copy=[ordered]@{};foreach($x in $entryMap.Keys){$copy[$x]=$entryMap[$x]};$copy['manifest.json']=Bytes (,@{Config=$confName;RepoTags=@(('example.invalid/library/'+$legacy.archive.archiveTag));Layers=$layers});$t=Tar $copy;try{Read-SupportArchiveMetadata $t $legacy}finally{$t.Dispose()}}
Reject legacy-same-tag-twice-with-two-representations {$copy=[ordered]@{};foreach($x in $entryMap.Keys){$copy[$x]=$entryMap[$x]};$copy['manifest.json']=Bytes (,@{Config=$confName;RepoTags=@($legacy.archive.archiveTag,('docker.io/library/'+$legacy.archive.archiveTag));Layers=$layers});$t=Tar $copy;try{Read-SupportArchiveMetadata $t $legacy}finally{$t.Dispose()}}
Reject unexpected-second-tag {$copy=[ordered]@{};foreach($x in $entryMap.Keys){$copy[$x]=$entryMap[$x]};$copy['manifest.json']=Bytes (,@{Config=$confName;RepoTags=@($legacy.archive.archiveTag,'unrelated:latest');Layers=$layers});$t=Tar $copy;try{Read-SupportArchiveMetadata $t $legacy}finally{$t.Dispose()}}
Reject wrong-config-hash {$copy=[ordered]@{};foreach($x in $entryMap.Keys){$copy[$x]=$entryMap[$x]};$copy[$confName]=[byte[]]@(1,2,3);$t=Tar $copy;try{Read-SupportArchiveMetadata $t $legacy}finally{$t.Dispose()}}
# Modern docker save OCI direct manifest metadata fixture (all synthetic).
$oci=C $legacy;$oci.archive.format='docker-save-oci'
$blobConfig='blobs/sha256/'+$oci.image.configDigest.Substring(7)
$layerDescriptors=@('8','9','a' | ForEach-Object {@{digest=('sha256:'+($_*64));size=3;mediaType='application/vnd.oci.image.layer.v1.tar'}})
$leafBytes=Bytes @{schemaVersion=2;config=@{digest=$oci.image.configDigest;size=$configBytes.Length};layers=$layerDescriptors}
$oci.image.rootDigest=Digest $leafBytes;$oci.image.platformManifestDigest=$oci.image.rootDigest;$oci.image.engineId=$oci.image.rootDigest
$blobLeaf='blobs/sha256/'+$oci.image.rootDigest.Substring(7)
$layerNames=@($layerDescriptors|ForEach-Object {'blobs/sha256/'+$_.digest.Substring(7)})
$o=[ordered]@{}
foreach($x in $layerNames){$o[$x]=[byte[]]@(1,2,3)}
$o[$blobConfig]=$configBytes;$o[$blobLeaf]=$leafBytes
$o['manifest.json']=Bytes (,@{Config=$blobConfig;RepoTags=@($oci.archive.archiveTag);Layers=$layerNames})
$o['oci-layout']=Bytes @{imageLayoutVersion='1.0.0'}
$o['index.json']=Bytes @{schemaVersion=2;manifests=@(@{digest=$oci.image.rootDigest;size=$leafBytes.Length;annotations=@{'io.containerd.image.name'=('docker.io/library/'+$oci.archive.archiveTag)}})}
Check oci-archive-metadata {$t=Tar $o;try{Read-SupportArchiveMetadata $t $oci}finally{$t.Dispose()}}
Reject oci-other-root {$copy=[ordered]@{};foreach($x in $o.Keys){$copy[$x]=$o[$x]};$copy['index.json']=Bytes @{schemaVersion=2;manifests=@(@{digest=$oci.image.rootDigest;size=$leafBytes.Length;annotations=@{'io.containerd.image.name'='unrelated:latest'}})};$t=Tar $copy;try{Read-SupportArchiveMetadata $t $oci}finally{$t.Dispose()}}
foreach($path in @('scripts/lib/monitoring-support.ps1','scripts/load-verified-monitoring-support.ps1','scripts/tests/test-prometheus-rules.ps1','scripts/scan-build-inputs.ps1','scripts/tests/test-monitoring-support-source.ps1')){
 $tokens=$null;$errors=$null
 [void][System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root $path),[ref]$tokens,[ref]$errors)
 if ($errors.Count) { throw ('Source parse failed: '+$path) }
}
Check original-rule-commands {
 $s=Get-Content -LiteralPath (Join-Path $root 'scripts/tests/test-prometheus-rules.ps1') -Raw
 if (!$s.Contains('check rules alerts.yml') -or !$s.Contains('test rules alerts.test.yml') -or !$s.Contains("'--pull', 'never'") -or !$s.Contains('load-verified-monitoring-support.ps1')){throw 'original required commands absent'}
}
Check exact-scanner-helper-seam {
 $s=Get-Content -LiteralPath (Join-Path $root 'scripts/scan-build-inputs.ps1') -Raw
 if (!$s.Contains("Invoke-InputScan 'prometheus-rules' image") -or !$s.Contains("'lang-pkgs'") -or !$s.Contains('Find-SupportLocalImage $prom $support') -or !$s.Contains('CAMPUS_MONITORING_RULES_MANIFEST_SHA256')) {throw 'exact tested helper scan seam absent'}
}
Write-Host ('PURE_SOURCE_ONLY_PASS '+$script:passed+' no network/Docker')
