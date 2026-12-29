"""Build a tiny read-only Maven EventSpy from this checkout against the already verified Maven home."""
import hashlib
from pathlib import Path
import shutil
import re
import subprocess
import sys
from zipfile import ZipFile,ZIP_STORED,ZipInfo

XML=b"""<component-set><components><component><role>org.apache.maven.eventspy.EventSpy</role><role-hint>campuseats-prefix-source-receipt</role-hint><implementation>campuseats.build.PrefixSourceSpy</implementation><instantiation-strategy>singleton</instantiation-strategy></component></components></component-set>"""
def sha(data):return hashlib.sha256(data).hexdigest()
def build(home,private):
    home=home.resolve(strict=True);private=private.resolve(strict=True)
    core=home/"lib/maven-core-3.10.3.jar"
    if not core.is_file():raise ValueError("Require verified Maven 3.10.3")
    source=Path(__file__).with_name("PrefixSourceSpy.java")
    classes=private/"compiled-source-observer";classes.mkdir();javac=shutil.which("javac")
    if not javac:raise ValueError("Java compiler missing")
    version=subprocess.run([javac,"-version"],check=True,capture_output=True).stdout.strip()
    if not re.fullmatch(rb"javac [0-9][0-9A-Za-z.+_-]*",version):raise ValueError("Unknown compiler version")
    # No annotation processors or downloaded plugins. Only Java and the distribution were used.
    subprocess.run([javac,"-proc:none","-encoding","UTF-8","--release","17","-cp",str(home/"lib/*"),"-d",classes,source],check=True)
    member="campuseats/build/PrefixSourceSpy.class";classbytes=(classes/member).read_bytes()
    if sorted(p.relative_to(classes).as_posix() for p in classes.rglob("*.class"))!=[member]:raise ValueError("Unexpected generated code")
    archive=private/"campuseats-source-observer.jar"
    with ZipFile(archive,"x") as z:
        for name,b in ((member,classbytes),("META-INF/plexus/components.xml",XML)):
            info=ZipInfo(name,(1980,1,1,0,0,0));info.compress_type=ZIP_STORED;z.writestr(info,b)
    return {"sourceSha256":sha(source.read_bytes()),"javaClassSha256":sha(classbytes),"descriptorSha256":sha(XML),
            "jarSha256":sha(archive.read_bytes()),"mavenCoreSha256":sha(core.read_bytes()),
            "compilerSha256":sha(Path(javac).resolve(strict=True).read_bytes()),"compilerVersionSha256":sha(version)}
if __name__=="__main__":
    import json
    home,private=map(Path,sys.argv[1:]);proof=build(home,private)
    with (private/"observer-build.json").open("x",encoding="utf8") as f:json.dump(proof,f,sort_keys=True)
