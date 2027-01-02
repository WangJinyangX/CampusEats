"""Bind the original cold pull to an approved, single-run, runner-local immutable source."""
import json
from hashlib import sha256
import re
import subprocess

from build_ryuk_alpine_fixture import daemon_roots, detail, docker, export_binding
from ryuk_alpine_materials import BUNDLE, regular
from ryuk_fixture_inventory import runtime
from ryuk_fixture_oci import MAX_TAR, ValidatedImage, check
from ryuk_fixture_source import LoopbackFixture


class PulledFixture:
    def __init__(self,tmp,daemon):
        self.daemon=daemon;self.work=tmp/"campuseats-ryuk-appliance"
        self.meta=json.loads(regular(self.work/"final-source.json",65536))
        orig=json.loads(regular(self.work/"signed-materials.json",512*1024))
        data=regular(self.work/"final-physical.tar",MAX_TAR)
        self.image=ValidatedImage.from_docker_save(data,self.meta["tag"],self.meta["engineId"],self.meta["layers"])
        check(all(self.meta.get(k)==v for k,v in self.image.summary().items()),"same-run validated OCI identity")
        raw=regular(self.work/"final-private-bake.json",2*1024**2)
        check(self.meta["metadataSha256"]==sha256(raw).hexdigest() and
              self.meta["buildkit"]==export_binding(self.image,json.loads(raw),daemon),"same-run physical build evidence")
        self.pulled_id=None
        lock=json.loads(regular(BUNDLE/"alpine-rootfs-lock.json",80000))
        recomputed=runtime(self.image,lock,orig["signedRuntimeELFs"])
        saved=json.loads(regular(self.work/"final-inventory.json",128*1024)); changed=saved.pop("explicitRootLockOnly")
        check(changed in ([],["etc/shadow"]) and saved==recomputed,"real maintained runtime inventory")
        self.src=LoopbackFixture(self.image)

    def same(self):
        check(docker("info","--format","{{.ID}}")==self.daemon,"the dedicated daemon did not change")

    def cold(self):
        self.same()
        registry=json.loads(docker("info","--format","{{json .RegistryConfig.InsecureRegistryCIDRs}}"))
        check(isinstance(registry,list) and "127.0.0.0/8" in registry,
              "the existing daemon must already permit the localhost fixture; never change daemon trust")
        self.cold_identity()

    def cold_identity(self):
        roots=daemon_roots()
        check(not roots&{self.image.config_id,self.image.engine_id,self.image.manifest},"logical target must be absent")
        for root in roots:
            check(re.fullmatch(r"sha256:[0-9a-f]{64}",root),"known baseline engine root")
            layers=json.loads(docker("image","inspect","--format","{{json .RootFS.Layers}}",root))
            check((layers is None or isinstance(layers,list)) and layers!=self.image.diff_ids,
                  "a baseline image could already refer to the candidate content")
        check(self.ref_absent(self.src.ref),"immutable target already present")

    @staticmethod
    def ref_absent(ref):
        proc=subprocess.run(["docker","image","inspect","--format","{{.Id}}",ref],capture_output=True,text=True,timeout=25)
        if proc.returncode==0:
            check(re.fullmatch(r"sha256:[0-9a-f]{64}",proc.stdout.strip()),"invalid target inspect result")
            return False
        check(proc.returncode==1 and not proc.stdout.strip().strip("[]") and
              re.fullmatch(r"(?:Error response from daemon:|Error:)\s+No such (?:object|image):\s*"+
                           re.escape(ref)+r"\s*",proc.stderr,re.IGNORECASE),
              "explicit target absence, not an unknown Docker error")
        return True

    def confirmed_pull(self):
        self.same()
        info=detail(self.src.ref)
        # We served only the platform manifest; the unserved BuildKit index cannot be an alias for the pull.
        check(info["id"] in (self.image.config_id,self.image.manifest) and info["layers"]==self.image.diff_ids and
              self.src.ref in (info["refs"] or []),"exact served manifest and physical config/diffIDs")
        if self.pulled_id is not None:
            check(info["id"]==self.pulled_id,"the originally observed pull changed before retirement")
        self.pulled_id=info["id"]
        return info

    def validate(self):
        info=self.confirmed_pull()
        return {"ref":self.src.ref,"engineId":info["id"],"config":self.image.config_id,
                "os":"linux","arch":"amd64","layers":info["layers"],
                "localSource":self.src.report(),"identity":self.image.summary()}

    def retire(self):
        self.same()
        if self.ref_absent(self.src.ref):
            return
        info=self.confirmed_pull()
        check(info["id"] not in self.prior and not info["tags"] and info["refs"]==[self.src.ref] and
              not docker("ps","--all","--no-trunc","--quiet","--filter","ancestor="+info["id"]),
              "only the original test's unique digest ref can be retired")
        docker("image","rm","--no-prune",self.src.ref)
        self.same()
        check(info["id"] not in daemon_roots() and self.ref_absent(self.src.ref),"owned fixture reference retired")

    def __enter__(self):
        self.same();self.prior=daemon_roots();self.src.__enter__()
        try:self.cold()
        except BaseException:
            self.src.__exit__(None,None,None)
            raise
        return self

    def __exit__(self,*exc):
        try:self.retire()
        finally:
            self.src.__exit__(*exc)
            check(daemon_roots()==self.prior,"all baseline images and only baseline images remain")
