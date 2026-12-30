"""Offline regressions against the same PowerShell layer/database checks used on the hosted runner."""
import json
from pathlib import Path
from shutil import which
import subprocess
from tempfile import TemporaryDirectory
import unittest


class Binding(unittest.TestCase):
    def test_real_hashes_and_ordered_image_metadata(self):
        shell=which("pwsh") or which("powershell")
        self.assertIsNotNone(shell,"PowerShell is required by the underlying scan")
        helper=Path(__file__).with_name("ryuk-stage-scan-binding.ps1").resolve()
        with TemporaryDirectory() as name:
            temp=Path(name);db=temp/"db";db.mkdir()
            (db/"metadata.json").write_text(json.dumps({"UpdatedAt":"2026-12-30T00:00:00Z"}),encoding="ascii")
            (db/"trivy.db").write_bytes(b"synthetic database only")
            cmd=r"""
$ErrorActionPreference='Stop'
. $env:SYNTHETIC_B2_HELPER
function MustReject([scriptblock]$action) {
  $didReject=$false;try { & $action } catch { $didReject=$true }
  if (!$didReject) { throw 'Unexpected pass for a negative test.' }
}
$a=Get-B2DBBinding $env:SYNTHETIC_B2_ROOT
Assert-B2SameDB $a (Get-B2DBBinding $env:SYNTHETIC_B2_ROOT)
Add-Content -LiteralPath (Join-Path $env:SYNTHETIC_B2_ROOT 'db/trivy.db') -Value 'changed'
MustReject {Assert-B2SameDB $a (Get-B2DBBinding $env:SYNTHETIC_B2_ROOT)}
$b=Get-B2DBBinding $env:SYNTHETIC_B2_ROOT
Add-Content -LiteralPath (Join-Path $env:SYNTHETIC_B2_ROOT 'db/metadata.json') -Value ' '
MustReject {Assert-B2SameDB $b (Get-B2DBBinding $env:SYNTHETIC_B2_ROOT)}
$x='sha256:'+('a'*64);$y='sha256:'+('b'*64);$c='sha256:'+('c'*64)
$src=@{config=$c;diffIDs=@($x,$y)}
$m=@{ImageID=$c;DiffIDs=@($x,$y); ImageConfig=@{rootfs=@{type='layers';diff_ids=@($x,$y)}}}
Assert-B2ScanImage $m $src
$m.DiffIDs=@($y,$x); MustReject {Assert-B2ScanImage $m $src}
$m.DiffIDs=@($x,$y);$m.ImageConfig.rootfs.diff_ids=@($x);MustReject {Assert-B2ScanImage $m $src}
$m.ImageConfig.rootfs.diff_ids=@($x,$y);$m.ImageID=$x;MustReject {Assert-B2ScanImage $m $src}
"""
            import os
            env=dict(os.environ,SYNTHETIC_B2_HELPER=str(helper),SYNTHETIC_B2_ROOT=name)
            result=subprocess.run([shell,"-NoProfile","-NonInteractive","-Command",cmd],env=env,
                                  stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=40)
            self.assertEqual(result.returncode,0,result.stderr.decode(errors="replace"))
