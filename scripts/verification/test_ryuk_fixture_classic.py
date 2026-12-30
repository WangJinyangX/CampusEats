"""Moby's config response is not the platform manifest. Proof is scoped to the actual store."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from build_ryuk_alpine_fixture import classic_builder_listing, export_binding, record_ownership, retire, save_evidence
from ryuk_fixture_oci import DOCKER_CFG, MAN, ValidatedImage, ident
from test_ryuk_fixture_oci import derived, j, native, pack


TAG="campuseats-ryuk-build:"+"a"*32
DAEMON="fixture-test-only"
LISTING="Name: default\nDriver: docker\n\nNodes:\nName: default\nEndpoint: default\nStatus: running"


def export():
    source=derived()
    blobs=native(source)
    row={"Config":"blobs/sha256/"+source.config_id[7:],"RepoTags":[TAG],
         "Layers":["blobs/sha256/"+x[7:] for x in source.layer_ids]}
    raw=pack(blobs+[("manifest.json",j([row]))])
    obj=ValidatedImage.from_docker_save(raw,TAG,source.config_id,source.diff_ids)
    meta={"containerimage.config.digest":obj.config_id,"containerimage.digest":obj.config_id,
          "image.name":"docker.io/library/"+TAG,
          "containerimage.descriptor":{"digest":obj.config_id,"mediaType":DOCKER_CFG,
                                      "size":len(obj.blob_payloads[obj.config_id][1])}}
    return obj,raw,meta


def docker_observer(overrides=None):
    lookup={
        ("info","--format","{{.ID}}"):DAEMON,
        ("buildx","inspect"):LISTING,
        ("context","show"):"default",("context","inspect","--format","{{.Endpoints.docker.Host}}"):"unix:///var/run/docker.sock",
        ("info","--format","{{.Driver}}"):"overlay2"}
    lookup.update(overrides or {})
    return lambda *args:lookup[args]


class MobyExport(unittest.TestCase):
    def test_real_selector_and_config_not_platform_with_and_without_explicit_descriptor(self):
        img,_,md=export()
        with patch("build_ryuk_alpine_fixture.docker",side_effect=docker_observer()):
            for has_desc in (True,False):
                if not has_desc:del md["containerimage.descriptor"]
                got=export_binding(img,md,DAEMON)
                self.assertEqual(got,{"root":img.config_id,"role":"moby-classic-config","media":DOCKER_CFG,
                                     "bytes":len(img.blob_payloads[img.config_id][1]),"descriptorSupplied":has_desc,
                                     "platform":img.manifest,"config":img.config_id,"engineId":img.engine_id})
                self.assertNotEqual(img.manifest,img.config_id)

    def test_wrong_driver_node_context_socket_store_or_daemon_never_accepts_config_as_manifest(self):
        img,_,md=export()
        for override in [
                {("buildx","inspect"):LISTING.replace("Driver: docker","Driver: docker-container")},
                {("buildx","inspect"):LISTING.replace("Endpoint: default","Endpoint: elsewhere")},
                {("context","show"):"unrelated"},{("info","--format","{{.Driver}}"):"overlayfs"},
                {("context","inspect","--format","{{.Endpoints.docker.Host}}"):"tcp://invalid"},
                {("info","--format","{{.ID}}"):"other-daemon"}]:
            with patch("build_ryuk_alpine_fixture.docker",side_effect=docker_observer(override)),self.assertRaises(ValueError):
                export_binding(img,md,DAEMON)

    def test_missing_or_duplicate_nodes_and_current_driver_do_not_qualify(self):
        self.assertTrue(classic_builder_listing(LISTING.replace("Endpoint: default","Endpoint: unix:///var/run/docker.sock")))
        for bad in (LISTING.replace("Status: running","Status: inactive"),LISTING+"\nName: another",
                    LISTING+"\nEndpoint: default",LISTING.replace("Nodes:","wrong"),LISTING.replace("Name: default","Name: wrong")):
            self.assertFalse(classic_builder_listing(bad))

    def test_unknown_or_substituted_desc_name_or_config_refused(self):
        img,_,m=export()
        with patch("build_ryuk_alpine_fixture.docker",side_effect=docker_observer()):
            for bad in [dict(m,**{"containerimage.descriptor":d}) for d in [
                None,dict(m["containerimage.descriptor"],mediaType=MAN),dict(m["containerimage.descriptor"],size=1),
                dict(m["containerimage.descriptor"],digest=img.manifest),dict(m["containerimage.descriptor"],urls=["elsewhere"])]]+[
                dict(m,**{"containerimage.config.digest":img.manifest}),dict(m,**{"image.name":"other:latest"})]:
                with self.assertRaises(ValueError):export_binding(img,bad,DAEMON)
            with self.assertRaises(ValueError):
                export_binding(derived(),m,DAEMON)

    def test_untrusted_proof_and_unknown_error_not_public_diagnostic(self):
        img,raw,md=export();probe={"id":img.engine_id,"layers":img.diff_ids}
        with TemporaryDirectory() as d,patch("build_ryuk_alpine_fixture.docker",side_effect=docker_observer()):
            p=(Path(d)/"actual.tar").resolve();p.write_bytes(raw)
            state={}
            with self.assertRaises(ValueError):
                save_evidence(p,TAG,probe,dict(md,**{"image.name":"untrusted-private-value"}),DAEMON,"build",state)
            self.assertEqual(state,{"phase":"build-buildkit-bind-classic-name"})
            with self.assertRaises(ValueError):
                save_evidence(p,TAG,dict(probe,id=ident(b"other")),md,DAEMON,"final",state)
            self.assertEqual(state,{"phase":"final-saved-archive-engine-selected-path"})
            with patch("build_ryuk_alpine_fixture.ValidatedImage.from_docker_save",side_effect=KeyError("private path")),self.assertRaises(KeyError):
                save_evidence(p,TAG,probe,md,DAEMON,"build",state)
            self.assertEqual(state,{"phase":"build-saved-archive"})

    def test_after_bound_owner_evidence_failure_retires_only_its_exact_tag(self):
        img,_,_=export(); probe={"id":img.engine_id,"layers":img.diff_ids,"tags":[TAG],"refs":[]}
        records={}; prior=set()
        with patch("build_ryuk_alpine_fixture.owned") as own:
            record_ownership(records,"build",DAEMON,TAG,probe,prior)
            own.assert_called_once_with(DAEMON,TAG,probe,prior)
        calls=[]
        def d(*args):
            calls.append(args)
            if args[0:2]==("image","ls"):
                return "" if ("image","rm","--no-prune",TAG) in calls else probe["id"]
            if args==("image","rm","--no-prune",TAG):return ""
            raise AssertionError("unexpected Docker command")
        with patch("build_ryuk_alpine_fixture.docker",side_effect=d),patch("build_ryuk_alpine_fixture.detail",return_value=probe),patch("build_ryuk_alpine_fixture.owned"),patch("build_ryuk_alpine_fixture.daemon_roots",return_value=set()):
            retire(DAEMON,TAG,prior,records["build"])
        self.assertEqual([c for c in calls if c[:2]==("image","rm")],[("image","rm","--no-prune",TAG)])
        with patch("build_ryuk_alpine_fixture.owned",side_effect=ValueError("preexisting")),self.assertRaises(ValueError):
            record_ownership(records,"final",DAEMON,TAG,probe,prior)
        self.assertNotIn("final",records)
