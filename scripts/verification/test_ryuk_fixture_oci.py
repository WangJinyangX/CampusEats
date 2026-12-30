import copy
from hashlib import sha256
from io import BytesIO
import json
import tarfile
import unittest

from ryuk_fixture_oci import CFG, INDEX, MAN, OCI, ValidatedImage, ident
from ryuk_fixture_source import LoopbackFixture, response


def j(x):return json.dumps(x,separators=(",",":"),sort_keys=True).encode()


def pack(files):
    buf=BytesIO()
    with tarfile.open(fileobj=buf,mode="w:") as dst:
        for name,data in files:
            info=tarfile.TarInfo(name);info.size=len(data);dst.addfile(info,BytesIO(data))
    return buf.getvalue()


def legacy():
    layer=pack([("etc/alpine-release",b"3.25.1\n")]);diff=ident(layer)
    c=j({"os":"linux","architecture":"amd64","rootfs":{"type":"layers","diff_ids":[diff]},
         "config":{"Cmd":["/bin/sh"]}})
    config=ident(c);cfgname=config[7:]+".json";layer_name=sha256(b"chain").hexdigest()+"/layer.tar"
    md={"Config":cfgname,"Layers":[layer_name],"RepoTags":["campuseats-fixture:owned"]}
    return [(cfgname,c),(layer_name,layer),("manifest.json",j([md]))],config,diff


def derived():
    files,c,d=legacy()
    return ValidatedImage.from_docker_save(pack(files),"campuseats-fixture:owned",c,[d])


def native(obj, extra=None):
    files=[("oci-layout",j({"imageLayoutVersion":"1.0.0"}))]
    spec={"mediaType":MAN,"size":len(obj.manifest_bytes),"digest":obj.manifest,"platform":{"os":"linux","architecture":"amd64"}}
    files.extend(("blobs/sha256/"+dg[7:],b) for dg,(_,b) in obj.blob_payloads.items())
    files.append(("blobs/sha256/"+obj.manifest[7:],obj.manifest_bytes))
    idx={"schemaVersion":2,"mediaType":INDEX,"manifests":[spec]}
    if extra:idx["manifests"].append(extra)
    files.append(("index.json",j(idx)))
    return files


class ImageEvidence(unittest.TestCase):
    def test_legacy_truthfully_derived_then_native_exact_hashes(self):
        obj=derived()
        self.assertEqual(obj.summary()["source"],"derived-oci-from-verified-docker-save")
        self.assertIsNone(obj.summary()["sourceIndex"])
        clone=ValidatedImage(pack(native(obj)))
        self.assertEqual((clone.manifest,clone.config_id,clone.diff_ids),(obj.manifest,obj.config_id,obj.diff_ids))
        self.assertEqual(clone.summary()["source"],"oci-layout")
        self.assertEqual({a[:6] for a in obj.layer_ids},{"sha256"})
        self.assertFalse(any("index.json" in k for k in obj.published_routes()))

    def test_engine_identity_layers_and_tags_required(self):
        files,c,d=legacy()
        for tag,conf,diff in (("other",c,[d]),("campuseats-fixture:owned",ident(b"other"),[d]),
                              ("campuseats-fixture:owned",c,[ident(b"other")])):
            with self.assertRaises(ValueError):ValidatedImage.from_docker_save(pack(files),tag,conf,diff)
        bad=copy.deepcopy(files);bad[1]=(bad[1][0],b"changed")
        with self.assertRaises(ValueError):ValidatedImage.from_docker_save(pack(bad),"campuseats-fixture:owned",c,[d])

    def test_unknown_archive_file_ambiguous_platform_and_changed_content_fail(self):
        obj=derived(); files=native(obj); spec=json.loads(files[-1][1])["manifests"][0]
        for data in (files+[("../secrets",b"x")],files+[files[1]],native(obj,spec),
                     [(n,b"x" if n==files[1][0] else v) for n,v in files]):
            with self.assertRaises(ValueError):ValidatedImage(pack(data))

    def test_unpublished_attestation_not_routable(self):
        obj=derived(); att=j({"unpublished":True})
        desc={"mediaType":MAN,"size":len(att),"digest":ident(att),"platform":{"os":"unknown","architecture":"unknown"},
              "annotations":{"vnd.docker.reference.type":"attestation-manifest","vnd.docker.reference.digest":obj.manifest}}
        files=native(obj,desc)+[("blobs/sha256/"+ident(att)[7:],att)]
        result=ValidatedImage(pack(files))
        self.assertFalse(any(ident(att) in k for k in result.published_routes()))
        self.assertEqual(set(result.published_routes()),set(obj.published_routes()))

    def test_nested_index_store_actual_engine_and_buildkit_binding(self):
        img=derived(); entries=native(img); idx=entries.pop()[1]; idx_id=ident(idx)
        leaf=img.manifest
        d={"mediaType":INDEX,"digest":idx_id,"size":len(idx)}
        root=j({"schemaVersion":2,"mediaType":INDEX,"manifests":[d]})
        entries.extend([("blobs/sha256/"+idx_id[7:],idx),("index.json",root)])
        tag="campuseats-fixture:owned"; row={"RepoTags":[tag],"Config":"blobs/sha256/"+img.config_id[7:],
                                           "Layers":["blobs/sha256/"+x[7:] for x in img.layer_ids]}
        raw=pack(entries+[("manifest.json",j([row]))])
        for engine in [idx_id,leaf,img.config_id]:
            v=ValidatedImage.from_docker_save(raw,tag,engine,img.diff_ids)
            b=v.bind_buildkit({"containerimage.digest":idx_id,"containerimage.descriptor":d})
            self.assertEqual((b["root"],b["platform"],b["config"],b["engineId"]),(idx_id,leaf,img.config_id,engine))
            for bad in [{"containerimage.digest":img.config_id},{"containerimage.digest":ident(b"unselected")},
                        {"containerimage.digest":idx_id,"containerimage.descriptor":dict(d,size=1)},
                        {"containerimage.digest":idx_id,"containerimage.descriptor":dict(d,mediaType=MAN)},
                        {"containerimage.digest":idx_id,"containerimage.config.digest":leaf}]:
                with self.assertRaises(ValueError):v.bind_buildkit(bad)
        with self.assertRaises(ValueError):ValidatedImage.from_docker_save(raw,tag,ident(b"unselected"),img.diff_ids)

    def test_legacy_config_filename_and_synthetic_root_are_not_unverified_buildkit_identity(self):
        x=derived()
        self.assertEqual(x.bind_buildkit({"containerimage.digest":x.manifest})["platform"],x.manifest)
        with self.assertRaises(ValueError):x.bind_buildkit({"containerimage.digest":x.config_id})
        files,c,d=legacy(); fake=ident(b"other")[7:]+".json"; row=json.loads(files[-1][1]);row[0]["Config"]=fake
        bad=[(fake,files[0][1]),files[1],("manifest.json",j(row))]
        with self.assertRaises(ValueError):ValidatedImage.from_docker_save(pack(bad),"campuseats-fixture:owned",c,[d])

    def test_all_routes_fixed_scope_no_write_no_listing(self):
        obj=derived();routes=obj.published_routes();root="/v2/campuseats/ryuk-fixture/"
        for bad in ("/",root+"tags/list",root+"manifests/latest",root+"manifests/"+obj.manifest+"?x=1",
                    root+"blobs/"+ident(b"other"),root+"../../something"):
            self.assertEqual(response(routes,"GET",bad)[0],404)
        for verb in ("POST","PUT","PATCH","DELETE"):
            self.assertEqual(response(routes,verb,"/v2/")[0],405)
        self.assertEqual(response(routes,"GET","/v2/"),(200,"application/json",None,b"{}"))
        self.assertEqual(response(routes,"GET",root+"manifests/"+obj.manifest),(200,MAN,obj.manifest,obj.manifest_bytes))
        self.assertEqual(response(routes,"HEAD",root+"blobs/"+obj.config_id)[0:3],(200,CFG,obj.config_id))

    def test_bounded_range_complete_or_refused(self):
        obj=derived();routes=obj.published_routes();path="/v2/campuseats/ryuk-fixture/blobs/"+obj.config_id
        self.assertEqual(response(routes,"GET",path,"bytes=1-2")[3],obj.blob_payloads[obj.config_id][1][1:3])
        self.assertEqual(response(routes,"GET",path,"bytes=0-")[0],206)
        for bad in ("bytes=-5","bytes=2-1","bytes=1-9999999","bytes=0-1,3-5","other"):
            self.assertEqual(response(routes,"GET",path,bad)[0],416)

    def test_completed_manifest_get_not_head_or_partial(self):
        o=derived(); src=LoopbackFixture(o)
        src.events=[("HEAD",o.manifest,200,len(o.manifest_bytes)),("GET",o.manifest,206,7)]
        with self.assertRaises(ValueError):src.report()
        src.events.append(("GET",o.manifest,200,len(o.manifest_bytes)))
        out=src.report();self.assertFalse(out["publishedOutsideRunner"])
        self.assertEqual(out["getBytes"][o.config_id],0)
