import os
from pathlib import Path
import sys
import unittest
import xml.etree.ElementTree as ET
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"verification"))
from maven_binary_scope import SUREFIRE_BOOTER_356,decode_fork_classpath

class SurefireDisplayClasspathTest(unittest.TestCase):
    def xml(self,entries,original=None,real="surefirebooter-20261230005750439_3.jar"):
        root=ET.Element("testsuite");props=ET.SubElement(root,"properties")
        java=os.pathsep.join(entries)
        for key,value in (("java.class.path",java),("surefire.test.class.path",java if original is None else original),
                          ("surefire.real.class.path",str(Path.cwd()/real))):
            ET.SubElement(props,"property",name=key,value=value)
        return root
    def test_exact_upstream_display_marker_does_not_invent_current_working_directory(self):
        paths=[str(Path.cwd()/"classes"),str(Path.cwd()/"library.jar")]
        self.assertEqual(decode_fork_classpath(self.xml([*paths,""]),SUREFIRE_BOOTER_356),paths)
    def test_unchanged_plain_classpath_never_discards_nonempty_elements(self):
        paths=[str(Path.cwd()/"classes"),str(Path.cwd()/"library.jar")]
        self.assertEqual(decode_fork_classpath(self.xml(paths),None),paths)
    def test_unknown_tool_lossy_mismatch_or_unapproved_empty_members_fail(self):
        p=str(Path.cwd()/"classes")
        for x,tool in ((self.xml([p,""]),None),(self.xml([p,""],original=p),SUREFIRE_BOOTER_356),
          (self.xml([p,""],real="random.jar"),SUREFIRE_BOOTER_356),(self.xml([p,"",""]),SUREFIRE_BOOTER_356),
          (self.xml(["",p,""]),SUREFIRE_BOOTER_356),(self.xml(["relative.jar",""]),SUREFIRE_BOOTER_356)):
            with self.assertRaises(ValueError):decode_fork_classpath(x,tool)
    def test_duplicate_classpath_property_rejected(self):
        p=str(Path.cwd()/"classes");tree=self.xml([p,""])
        ET.SubElement(tree.find("properties"),"property",name="java.class.path",value=p)
        with self.assertRaises(ValueError):decode_fork_classpath(tree,SUREFIRE_BOOTER_356)
