"use strict";
// Deliberately not a package resolver. The fixed upstream Arborist graph and runtime
// execute real original hooks; a checked archive tree replaces only pacote's
// incompatible locked-archive extraction API.
const fs = require("node:fs");
const path = require("node:path");
const { createHash } = require("node:crypto");
const { createRequire } = require("node:module");
const assert = require("node:assert/strict");
const FIXTURE_LOCK = "39123e90433ac2fe11696067d9c97c8897500d05700d764905e4b28c45a43b18";
const TOOL_LOCK = "3513531b435d808ab09a2f9bd125535405b0fbfa2debdb10ec48205f9ec9e1d7";
const EXPECTED = { "cpu-features@0.0.10": true, "protobufjs@7.6.6": true, "ssh2@1.17.0": true };
const digest = (b) => createHash("sha256").update(b).digest("hex");
const read = (p) => JSON.parse(fs.readFileSync(p, "utf8"));
function within(parent, child) {
  const rel = path.relative(parent, child);
  return rel !== ".." && !rel.startsWith(".." + path.sep) && !path.isAbsolute(rel);
}
function exactLock(p,gitHash,winHash) {
  const raw=fs.readFileSync(p), sha=digest(raw);
  assert([gitHash,winHash].includes(sha));
  assert.equal(digest(Buffer.from(raw.toString("utf8").replace(/\r\n/g,"\n"))),gitHash);
  return sha;
}
function expectVersion() { assert.equal(process.versions.node, "24.24.0", "Expected pinned official Node executable"); }
function actualNative(dir) {
  if (!fs.existsSync(dir)) return [];
  return fs.readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter((ent) => ent.isFile() && ent.name.endsWith(".node"))
    .map((ent) => { const f = path.join(ent.parentPath, ent.name); return { member: path.relative(dir, f).split(path.sep).join("/"), sha256:digest(fs.readFileSync(f)) }; });
}
function activeGraph(virtual, checks) {
  const active = new Set(), optionalPeerMissing = [];
  const target={os:process.platform,cpu:process.arch,...(process.platform==="linux" ? {libc:process.report.getReport().header.glibcVersionRuntime?"glibc":"musl"} : {})};
  function visit(node) {
    if (active.has(node.location)) return;
    active.add(node.location);
    for (const edge of node.edgesOut.values()) {
      if (!edge.to) {
        if (edge.type === "peerOptional") { optionalPeerMissing.push([node.location,edge.name,edge.spec]); continue; }
        throw Error("Missing required fixture graph edge: " + edge.name);
      }
      assert(edge.valid, "Invalid dependency/peer in locked graph");
      checks.checkPlatform(edge.to.target.package,false,target);
      assert(!edge.to.isLink,"The fixture lock contains only public registry inputs");
      visit(edge.to);
    }
  }
  visit(virtual); active.delete("");
  const inventory=[...virtual.inventory.values()].filter(n=>!n.isRoot).map(n=>n.location).sort();
  assert.deepEqual([...active].sort(),inventory,"Unexplained fixture path in the full lock");
  return {physicalPaths:inventory,optionalPeerMissing};
}
function writeNew(p,d) {fs.writeFileSync(p,JSON.stringify(d),{flag:"wx"});}
async function main() {
  const [mode,toolArg,fixtureArg,receiptPath,...rest] = process.argv.slice(2);
  assert(["plan","verify","activate"].includes(mode));
  expectVersion();
  const tool=fs.realpathSync(toolArg),root=fs.realpathSync(fixtureArg);
  const toolEvidence=read(receiptPath);
  assert.equal(toolEvidence.lockSha256,TOOL_LOCK);
  assert.equal(Object.keys(toolEvidence.packages).length,113);
  assert.equal(exactLock(path.join(tool,"package-lock.json"),TOOL_LOCK,"1c8447e39fad7a89c86b7c7ef50c54dca3912063da26cb582ef717d3462cf538"),toolEvidence.rawLockSha256);
  const requireTool=createRequire(path.join(tool,"package.json"));
  const Arb=requireTool("@npmcli/arborist"), run=requireTool("@npmcli/run-script"), checks=requireTool("npm-install-checks");
  assert.equal(requireTool("@npmcli/arborist/package.json").version,"10.0.5");
  assert.equal(requireTool("@npmcli/run-script/package.json").version,"11.0.1");
  const lock=path.join(root,"package-lock.json");
  const rawFixture=exactLock(lock,FIXTURE_LOCK,"cd84c3a4426095aa8415e2c1fe1fb1fc3d4300de621032e801d6d82b0402cce5");
  const opts={path:root,offline:true,save:false,audit:false,packageLock:true,binLinks:true,
    foregroundScripts:true,allowScripts:EXPECTED,cache:path.join(tool,"isolated-npm-cache")};
  const virtual=await new Arb(opts).loadVirtual(),graph=activeGraph(virtual,checks);
  const [prePath,output]=rest;
  if(mode==="plan") {assert.equal(rest.length,1);writeNew(prePath,{rootKind:"campuseats-fixture",node:process.version,platform:process.platform,arch:process.arch,lockSha256:FIXTURE_LOCK,...graph});return;}
  assert.equal(rest.length,2);
  const pre=read(prePath);assert.equal(pre.lockSha256,FIXTURE_LOCK);assert.equal(pre.rawLockSha256,rawFixture);
  assert.deepEqual(Object.keys(pre.packages).sort(),graph.physicalPaths);
  const arb=new Arb(opts),tree=await arb.loadActual();
  const nodes=[...tree.inventory.values()].filter(n=>!n.isRoot);
  assert.deepEqual(nodes.map(n=>n.location).sort(),graph.physicalPaths);
  const allowed={};
  for(const n of nodes) {
    const p=pre.packages[n.location], row=virtual.inventory.get(n.location);
    assert.equal(n.name,p.name); assert.equal(n.version,p.version);assert.equal(n.version,row.version);
    assert.equal(row.integrity,"sha512-"+Buffer.from(p.archiveSha512,"hex").toString("base64"));
    const actual = Object.fromEntries(["preinstall","install","postinstall"].flatMap(k => n.package.scripts?.[k] ? [[k,n.package.scripts[k]]] : []));
    assert.deepEqual(actual,p.hooks);
    if(Object.keys(actual).length) allowed[n.name+"@"+n.version]=true;
    assert(within(root,fs.realpathSync(n.path)));
  }
  assert.deepEqual(allowed,EXPECTED);
  const data={node:process.version,lockSha256:FIXTURE_LOCK,actualPhysicalPackages:nodes.length,lifecycleAllowlist:Object.keys(allowed).sort(),mode};
  if(mode==="verify"){writeNew(output,data);return;}
  assert.equal(process.platform,"linux","This formal native lifecycle is validated for Linux x64");
  assert.equal(process.arch,"x64");
  const nodeprefix=path.dirname(path.dirname(fs.realpathSync(process.execPath)));
  assert(fs.existsSync(path.join(nodeprefix,"include","node","node.h")),"Use the matching installed Node headers rather than a mutable download");
  process.env.npm_config_nodedir=nodeprefix;
  const nativeEvidence=require("./observe-native-build.cjs").prepare(root,tool,nodeprefix,requireTool);
  await arb.rebuild({nodes,handleOptionalFailure:false});
  const stages=["preinstall","install","postinstall","prepublish","preprepare","prepare","postprepare"],rootScripts=read(path.join(root,"package.json")).scripts||{};
  for(const event of stages) {if(rootScripts[event]) await run({path:root,event,args:[],stdio:"inherit"});}
  data.rootLifecycle=stages.filter(e=>rootScripts[e]);
  data.actualNativeBuild=nativeEvidence.close();
  data.nativeObserved={cpuFeatures:actualNative(path.join(root,"node_modules/cpu-features/build/Release")),ssh2:actualNative(path.join(root,"node_modules/ssh2/lib/protocol/crypto/build/Release"))};
  assert(data.nativeObserved.cpuFeatures.length,"CPU-features original native build produced no loadable artifact");
  const requireFixture=createRequire(path.join(root,"package.json"));
  assert.equal(typeof requireFixture("cpu-features"),"function");
  assert.equal(typeof requireFixture("testcontainers").GenericContainer,"function");
  assert.equal(typeof requireFixture("ssh2").Client,"function");
  // ssh2's published installer allows a plain JS fallback; report it as such.
  data.ssh2OptionalNative=data.nativeObserved.ssh2.length?"present":"upstream-js-fallback";
  assert.equal(digest(fs.readFileSync(lock)),rawFixture);
  writeNew(output,data);
}
if(require.main===module) main().catch(e=>{console.error(e.message);process.exitCode=1;});
module.exports={activeGraph,within};
