"""Bind the original cold pull to an approved, single-run, runner-local immutable source."""
import json
from pathlib import Path
import re
import subprocess

from build_ryuk_alpine_fixture import daemon_roots, detail, docker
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
        self.image=ValidatedImage.from_docker_save(data,self.meta["tag"],self.meta["config"],self.meta["layers"])
        check(all(self.meta.get(k)==v for k,v in self.image.summary().items()),"same-run validated OCI identity")
        lock=json.loads(regular(BUNDLE/"alpine-rootfs-lock.json",80000))
        recomputed=runtime(self.image,lock,orig["signedRuntimeELFs"])
        saved=json.loads(regular(self.work/"final-inventory.json",128*1024)); changed=saved.pop("explicitRootLockOnly")
        check(changed in ([],["etc/shadow"]) and saved==recomputed,"real maintained runtime inventory")
        self.src=LoopbackFixture(self.image)

    def same(self):
        check(docker("info","--format","{{.ID}}")==self.daemon,"the dedicated daemon did not change")

    def cold(self):
        self.same()
        check(self.image.config_id not in daemon_roots(),"target logical config must be absent before original create")
        proc=subprocess.run(["docker","image","inspect",self.src.ref],capture_output=True,text=True,timeout=25)
        check(proc.returncode==1 and not proc.stdout.strip().strip("[]") and
              re.fullmatch(r"(?:Error response from daemon:|Error:)\s+No such (?:object|image):\s*"+
                           re.escape(self.src.ref)+r"\s*",proc.stderr,re.IGNORECASE),
              "immutable target logical ref not found, not an unknown Docker error")

    def validate(self):
        self.same()
        info=detail(self.src.ref)
        check(info["id"]==self.image.config_id and info["layers"]==self.image.diff_ids and
              self.src.ref in (info["refs"] or []),"exact pulled manifest/config/ordered diffIDs")
        return {"ref":self.src.ref,"config":info["id"],"os":"linux","arch":"amd64","layers":info["layers"],
                "localSource":self.src.report(),"identity":self.image.summary()}

    def retire(self):
        self.same()
        if self.image.config_id not in daemon_roots():
            return
        info=detail(self.src.ref)
        check(info["id"]==self.image.config_id and info["layers"]==self.image.diff_ids and not info["tags"] and
              info["refs"]==[self.src.ref] and not docker("ps","--all","--no-trunc","--quiet","--filter","ancestor="+info["id"]),
              "only the original test's unique digest ref can be retired")
        docker("image","rm","--no-prune",self.src.ref)
        self.same()
        check(self.image.config_id not in daemon_roots(),"all owned fixture refs retired")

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
