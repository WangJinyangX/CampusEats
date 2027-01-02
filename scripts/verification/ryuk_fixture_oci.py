"""Verify every byte served for one OCI linux/amd64 fixture; never unpack paths to the host."""
import gzip
from hashlib import sha256
from io import BytesIO
import json
from pathlib import PurePosixPath
import re
import tarfile
import zlib

OCI="application/vnd.oci."
INDEX=OCI+"image.index.v1+json"
MAN=OCI+"image.manifest.v1+json"
CFG=OCI+"image.config.v1+json"
DOCKER_INDEX="application/vnd.docker.distribution.manifest.list.v2+json"
DOCKER_MAN="application/vnd.docker.distribution.manifest.v2+json"
DOCKER_CFG="application/vnd.docker.container.image.v1+json"
DOCKER_TAR="application/vnd.docker.image.rootfs.diff.tar"
LAYERS={OCI+"image.layer.v1.tar",OCI+"image.layer.v1.tar+gzip",DOCKER_TAR,DOCKER_TAR+".gzip"}
MAX_TAR=160*1024**2
MAX_LAYER=96*1024**2


# Only closed, fixed labels can leave a diagnostic runner. Never echo exception messages.
PROOF_FAILURES={
    "unexpected image directory":"archive-directory", "archive member":"archive-member",
    "actual physical blob identity":"blob-bytes", "exact single saved tag":"single-saved-tag",
    "explicit save config":"config-path", "engine export identity":"config-and-diffids",
    "Docker layer count":"saved-layer-count", "explicit saved layer":"saved-layer-path",
    "Docker archive actual ordered diffIDs":"saved-layer-diffid", "Docker OCI layout":"layout-version",
    "platform index":"index-shape", "known attestation descriptor only":"attestation-shape",
    "self-contained descriptor":"descriptor-shape", "descriptor binds physical bytes":"descriptor-bytes",
    "unknown descriptor role":"descriptor-type", "platform descriptor":"platform",
    "single actual platform manifest":"leaf-count", "actual image architecture":"architecture",
    "image manifest, not another artifact":"platform-manifest",
    "Docker saved selection and native OCI manifest disagree":"native-and-save-disagree",
    "engine root is on the selected descriptor path":"engine-selected-path",
    "BuildKit root has no matching physical manifest or index on selected path":"unbound-build-root",
    "classic exporter and physical config":"classic-config-identity",
    "classic explicit config descriptor":"classic-config-descriptor",
    "classic export name":"classic-name", "BuildKit descriptor identity and actual size":"root-descriptor",
    "reported config must be the physical selected config":"reported-config",
}


class ImageProofError(ValueError):
    def __init__(self, what):
        super().__init__("Invalid test image: "+what)
        self.public_code=PROOF_FAILURES.get(what,"other-checked-condition")


def check(ok,what):
    if not ok:raise ImageProofError(what)


def ident(blob):
    return "sha256:"+sha256(blob).hexdigest()


def unique(pairs):
    out={}
    for k,v in pairs:
        check(k not in out,"duplicate JSON field")
        out[k]=v
    return out


def obj(data):
    check(0<len(data)<=2*1024**2,"metadata size")
    return json.loads(data,object_pairs_hook=unique)


def archive(data):
    check(0<len(data)<=MAX_TAR,"physical OCI/Docker archive size")
    out={}
    with tarfile.open(fileobj=BytesIO(data),mode="r:") as source:
        for m in source:
            n=m.name.removeprefix("./")
            if m.isdir():
                check(n in (".","","blobs","blobs/sha256") or re.fullmatch("[a-f0-9]{64}",n),"unexpected image directory")
                continue
            hashed=bool(re.fullmatch(r"blobs/sha256/[a-f0-9]{64}",n))
            legacy=bool(re.fullmatch(r"[a-f0-9]{64}(?:\.json|/(?:json|VERSION|layer\.tar))",n))
            check(m.isfile() and n not in out and 0<m.size<=MAX_LAYER and
                  (n in {"index.json","oci-layout","manifest.json","repositories"} or hashed or legacy),"archive member")
            b=source.extractfile(m).read()
            check(len(b)==m.size and (not hashed or ident(b)[7:]==n[-64:]),"actual physical blob identity")
            out[n]=b
    return out


def descriptor(d,blobs,media):
    check(isinstance(d,dict) and d.get("mediaType") in media and
          re.fullmatch(r"sha256:[a-f0-9]{64}",d.get("digest","")) and
          type(d.get("size")) is int and d["size"]>0 and
          not set(d)&{"urls","data"},"self-contained descriptor")
    n="blobs/sha256/"+d["digest"][7:]
    check(n in blobs and len(blobs[n])==d["size"] and ident(blobs[n])==d["digest"],"descriptor binds physical bytes")
    return blobs[n]


def platform_doc(raw,blobs,depth=0):
    doc=obj(raw)
    check(depth<=3 and doc.get("schemaVersion")==2 and doc.get("mediaType",INDEX) in (INDEX,DOCKER_INDEX) and
          isinstance(doc.get("manifests"),list) and 0<len(doc["manifests"])<=20,"platform index")
    possible=[]
    for d in doc["manifests"]:
        mt=d.get("mediaType")
        anno=d.get("annotations",{})
        if anno.get("vnd.docker.reference.type")=="attestation-manifest":
            check(d.get("platform",{})=={"architecture":"unknown","os":"unknown"} and
                  re.fullmatch(r"sha256:[a-f0-9]{64}",anno.get("vnd.docker.reference.digest","")),
                  "known attestation descriptor only")
            # May contain builder metadata. It is never transmitted to the fixture registry.
            continue
        if mt in (INDEX,DOCKER_INDEX):
            inner=descriptor(d,blobs,{INDEX,DOCKER_INDEX}); possible.append(platform_doc(inner,blobs,depth+1));continue
        check(mt in (MAN,DOCKER_MAN),"unknown descriptor role")
        m=descriptor(d,blobs,{MAN,DOCKER_MAN}); p=d.get("platform",{})
        check(not p or (p.get("os")=="linux" and p.get("architecture")=="amd64" and
                        set(p)<= {"os","architecture","variant"} and p.get("variant","v1")=="v1"),"platform descriptor")
        possible.append((d["digest"],mt,m,{}))
    check(len(possible)==1,"single actual platform manifest")
    dg,mt,payload,ancestors=possible[0]
    ancestors[ident(raw)]=(doc.get("mediaType",INDEX),len(raw))
    return dg,mt,payload,ancestors


def layer_data(blob,mtype):
    if mtype in (OCI+"image.layer.v1.tar",DOCKER_TAR):
        check(len(blob)<=MAX_LAYER,"uncompressed layer size")
        return blob
    check(mtype in (OCI+"image.layer.v1.tar+gzip",DOCKER_TAR+".gzip"),"known compression")
    dec=zlib.decompressobj(31)
    raw=dec.decompress(blob,MAX_LAYER+1)
    check(0<len(raw)<=MAX_LAYER and dec.eof and not dec.unused_data and not dec.unconsumed_tail,"complete gzip layer")
    return raw


class ValidatedImage:
    def __init__(self,raw):
        blobs=archive(raw)
        check(obj(blobs["oci-layout"])=={"imageLayoutVersion":"1.0.0"},"OCI layout")
        self._oci(blobs)
        self.origin="oci-layout";self.archive_sha=ident(raw)

    def _oci(self,blobs):
        self.manifest,self.media,manifest,self.source_descriptors=platform_doc(blobs["index.json"],blobs)
        self.source_descriptors[self.manifest]=(self.media,len(manifest))
        self.source_leaf=self.manifest
        md=obj(manifest)
        check(md.get("schemaVersion")==2 and md.get("mediaType")==self.media and
              not set(md)&{"subject","artifactType"},"image manifest, not another artifact")
        conf=descriptor(md["config"],blobs,{CFG,DOCKER_CFG}); config=obj(conf)
        check(config["os"]=="linux" and config["architecture"]=="amd64" and
              config.get("variant","v1")=="v1" and config["rootfs"]["type"]=="layers","actual image architecture")
        ds=md["layers"]; diffs=config["rootfs"]["diff_ids"]
        check(0<len(ds)==len(diffs)<=24,"ordered layer/config manifests")
        self.config_id=md["config"]["digest"];self.config=config
        self.diff_ids=[]; self.layer_ids=[]; self.layers=[]
        self.blob_payloads={self.config_id:(md["config"]["mediaType"],conf)}
        for d,want in zip(ds,diffs):
            compressed=descriptor(d,blobs,LAYERS); plain=layer_data(compressed,d["mediaType"])
            check(ident(plain)==want,"true uncompressed ordered layer digest")
            self.layers.append(plain);self.diff_ids.append(want);self.layer_ids.append(d["digest"])
            self.blob_payloads[d["digest"]]=(d["mediaType"],compressed)
        self.manifest_bytes=manifest
        self.index_sha=ident(blobs["index.json"])

    @classmethod
    def from_docker_save(cls, raw, tag, engine_id, expected_diffids):
        """Original save bytes/identity remain distinct from the plain derived OCI manifest."""
        blobs=archive(raw)
        saved=obj(blobs["manifest.json"])
        check(isinstance(saved,list) and len(saved)==1 and saved[0].get("RepoTags")==[tag],"exact single saved tag")
        row=saved[0]; cfg=row["Config"]
        check(re.fullmatch(r"(?:blobs/sha256/[0-9a-f]{64}|[a-f0-9]{64}\.json)",cfg) and cfg in blobs,
              "explicit save config")
        conf=blobs[cfg];config=obj(conf)
        physical_config=ident(conf)
        check(cfg in (physical_config[7:]+".json","blobs/sha256/"+physical_config[7:]) and config["rootfs"]["diff_ids"]==list(expected_diffids) and
              config["rootfs"]["type"]=="layers" and (config["os"],config["architecture"])==("linux","amd64"),
              "engine export identity")
        layer_names=row["Layers"]
        check(len(layer_names)==len(expected_diffids) and 0<len(layer_names)<=24,"Docker layer count")
        layers=[]; compressed=[]
        for name,want in zip(layer_names,expected_diffids):
            check(re.fullmatch(r"(?:blobs/sha256/[0-9a-f]{64}|[a-f0-9]{64}/layer\.tar)",name) and name in blobs,
                  "explicit saved layer")
            data=blobs[name]
            plain=layer_data(data,OCI+"image.layer.v1.tar+gzip") if data[:2]==b"\x1f\x8b" else data
            check(ident(plain)==want,"Docker archive actual ordered diffIDs")
            layers.append(plain)
            # Canonical gzip timestamp and OS byte. Used when the export lacks an OCI image layout.
            gz=bytearray(gzip.compress(plain,compresslevel=6,mtime=0));gz[9]=255
            compressed.append(bytes(gz))
        result=cls.__new__(cls);result.engine_id=engine_id;result.saved_tag=tag
        result.source_descriptors={};result.source_leaf=None
        if "oci-layout" in blobs or "index.json" in blobs:
            check(obj(blobs["oci-layout"])=={"imageLayoutVersion":"1.0.0"},"Docker OCI layout")
            result._oci(blobs)
            check(result.config_id==physical_config and result.diff_ids==list(expected_diffids) and result.layers==layers,
                  "Docker saved selection and native OCI manifest disagree")
            check(engine_id in {physical_config,*result.source_descriptors},"engine root is on the selected descriptor path")
            result.origin="docker-save-with-oci"
            if result.media==MAN and result.blob_payloads[result.config_id][0]==CFG and all(
                    result.blob_payloads[k][0].startswith(OCI) for k in result.layer_ids):
                result.archive_sha=ident(raw)
                return result
        if not result.source_descriptors:
            check(engine_id==physical_config,"legacy image store ID must be the saved config digest")
        original_index=getattr(result,"index_sha",None)
        original_manifest=getattr(result,"manifest",None)
        def desc(kind,data):return {"mediaType":kind,"digest":ident(data),"size":len(data)}
        ct=OCI+"image.layer.v1.tar+gzip"; cds=[desc(ct,b) for b in compressed]
        mdoc={"schemaVersion":2,"mediaType":MAN,"config":desc(CFG,conf),"layers":cds}
        result.manifest_bytes=json.dumps(mdoc,separators=(",",":"),sort_keys=True).encode("ascii")
        result.manifest=ident(result.manifest_bytes);result.config_id=ident(conf);result.config=config
        result.diff_ids=list(expected_diffids);result.layer_ids=[d["digest"] for d in cds];result.layers=layers
        result.index_sha=original_index; result.original_manifest=original_manifest;result.media=MAN
        result.blob_payloads={result.config_id:(CFG,conf)}
        result.blob_payloads.update({d["digest"]:(ct,b) for d,b in zip(cds,compressed)})
        result.origin="derived-oci-from-verified-docker-save"
        result.archive_sha=ident(raw)
        return result

    def bind_buildkit(self,md,*,classic=False):
        """Bind the build output to bytes, never treating an engine ID as an image config by convention."""
        root=md.get("containerimage.digest")
        if classic and root==self.config_id:
            # The Moby classic exporter returns the image-store ID and config digest, NOT the
            # subsequently created Docker-save platform manifest. Require two independent roles.
            kind,physical=self.blob_payloads[self.config_id]
            check(self.engine_id==root==md.get("containerimage.config.digest")==ident(physical)
                  and kind in {CFG,DOCKER_CFG} and self.source_leaf in self.source_descriptors
                  and self.source_descriptors[self.source_leaf][0] in {MAN,DOCKER_MAN}
                  and self.source_leaf!=root and self.source_leaf!=self.index_sha,
                  "classic exporter and physical config")
            d=md.get("containerimage.descriptor")
            if "containerimage.descriptor" in md:
                check(isinstance(d,dict) and set(d)=={"digest","mediaType","size"}
                      and d["digest"]==root and d["mediaType"]==DOCKER_CFG and type(d["size"]) is int
                      and d["size"]==len(physical),"classic explicit config descriptor")
            check(md.get("image.name") in (self.saved_tag,"docker.io/library/"+self.saved_tag),
                  "classic export name")
            return {"root":root,"role":"moby-classic-config","media":DOCKER_CFG,"bytes":len(physical),
                    "descriptorSupplied":d is not None,"platform":self.source_leaf,
                    "config":self.config_id,"engineId":self.engine_id}
        # Otherwise a build root must be a physically proven actual image manifest or index.
        proven=self.source_descriptors or {self.manifest:(self.media,len(self.manifest_bytes))}
        check(root in proven,"BuildKit root has no matching physical manifest or index on selected path")
        media,size=proven[root]
        desc=md.get("containerimage.descriptor")
        if desc is not None:
            check(isinstance(desc,dict) and (desc.get("digest"),desc.get("mediaType"),desc.get("size"))==(root,media,size)
                  and type(desc["size"]) is int,"BuildKit descriptor identity and actual size")
        if "containerimage.config.digest" in md:
            check(md["containerimage.config.digest"]==self.config_id,"reported config must be the physical selected config")
        return {"root":root,"media":media,"bytes":size,"platform":self.source_leaf or self.manifest,
                "config":self.config_id,"engineId":self.engine_id}

    def published_routes(self):
        root="/v2/campuseats/ryuk-fixture/"
        paths={root+"manifests/"+self.manifest:(self.media,self.manifest,self.manifest_bytes)}
        for n,(ct,raw) in self.blob_payloads.items():
            paths[root+"blobs/"+n]=(ct,n,raw)
        return paths

    def summary(self):
        return {"source":self.origin,"archive":self.archive_sha,"sourceIndex":self.index_sha,"originalPlatform":getattr(self,"source_leaf",None) or getattr(self,"original_manifest",self.manifest),"manifest":self.manifest,"config":self.config_id,
                "layerDigests":self.layer_ids,"diffIDs":self.diff_ids}


def canonical_member(name):
    n=name.removeprefix("./").rstrip("/")
    check(n and PurePosixPath(n).as_posix()==n and not n.startswith("/") and
          all(x not in (".","..","") for x in n.split("/")) and "\\" not in n,"rootfs path")
    return n
