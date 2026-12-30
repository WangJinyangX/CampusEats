# Local evidence for the exact bytes consumed by the three diagnostic scans. Never uploaded.
function Get-B2ScanHash([string]$File) {
  $item=Get-Item -LiteralPath $File -Force -ErrorAction Stop
  if (!$item.PSIsContainer -and $item.Length -gt 0 -and !$item.LinkType) {
    return (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
  }
  throw 'Missing, linked or empty scanner input.'
}
function Get-B2DBBinding([string]$Cache) {
  $meta=Join-Path $Cache 'db/metadata.json'
  $m=Get-Content -LiteralPath $meta -Raw -ErrorAction Stop | ConvertFrom-Json
  if (!$m.UpdatedAt) { throw 'Missing database update identity.' }
  return [ordered]@{data=(Get-B2ScanHash (Join-Path $Cache 'db/trivy.db'));metadata=(Get-B2ScanHash $meta);updatedAt=$m.UpdatedAt}
}
function Assert-B2SameDB($Expected,$Actual) {
  if ($Expected.data -cne $Actual.data -or $Expected.metadata -cne $Actual.metadata -or
      $Expected.updatedAt -ne $Actual.updatedAt) { throw 'Physical scanner database or metadata changed between passes.' }
}
function Assert-B2ScanImage($ImageMetadata,$Source) {
  $want=@($Source.diffIDs)
  if (!$want.Count -or $ImageMetadata.ImageID -cne $Source.config -or
      $ImageMetadata.ImageConfig.rootfs.type -cne 'layers') { throw 'Actual image identity missing or divergent.' }
  $a=@($ImageMetadata.DiffIDs); $b=@($ImageMetadata.ImageConfig.rootfs.diff_ids)
  if ($a.Count -ne $want.Count -or $b.Count -ne $want.Count) { throw 'Wrong image layer count.' }
  for ($i=0;$i -lt $want.Count;$i++) {
    if ($want[$i] -cnotmatch '^sha256:[0-9a-f]{64}$' -or $a[$i] -cne $want[$i] -or $b[$i] -cne $want[$i]) {
      throw 'Wrong ordered image layer identity.'
    }
  }
}
