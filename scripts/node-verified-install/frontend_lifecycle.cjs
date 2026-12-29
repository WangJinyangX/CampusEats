"use strict";
const fs=require("node:fs"),path=require("node:path"),{createRequire}=require("node:module"),{createHash}=require("node:crypto"),assert=require("node:assert/strict");
const {LOCKS,LINK,SOURCE,exact}=require("./frontend_plan.cjs");
const {withExclusiveReceipt}=require("./fixed_io.cjs");
const h=b=>createHash("sha256").update(b).digest("hex");
const rd=p=>JSON.parse(fs.readFileSync(p));
function expectedHooks(scope) {
  return scope==="admin"?{}:{"core-js@3.50.0":true,"core-js-pure@3.50.0":true,"esbuild@0.28.2":true};
}
function rootStages(pkg) {
  return ["preinstall","install","postinstall","prepublish","preprepare","prepare","postprepare"].filter(k=>pkg.scripts?.[k]);
}
function checkPhysicalPackage(node,rec,scope) {
  assert.equal(node.packageName,rec.name);assert.equal(node.package.name,rec.name);
  assert.equal(node.version,rec.version);
  if(node.name!==rec.name){
    // The only dependency alias in the two fixed source locks. Its logical name,
    // origin and all incoming edges must still be the exact original npm alias.
    assert.equal(scope,"admin");assert.equal(node.location,"node_modules/@popperjs/core");
    assert.equal(node.name,"@popperjs/core");assert.equal(rec.name,"@sxzz/popperjs-es");assert.equal(node.version,"2.11.8");
    const incoming=[...node.edgesIn];assert(incoming.length>0);
    for(const edge of incoming){assert.equal(edge.name,node.name);assert.equal(edge.spec,"npm:@sxzz/popperjs-es@^2.11.8");assert(edge.valid);}
  }
}
function bindEdges(tree,expected,scope) {
  const nodes=[...tree.inventory.values()].filter(n=>!n.isRoot);
  const link=nodes.filter(n=>n.isLink),firstParty=nodes.filter(n=>!n.isLink&&n.location===SOURCE);
  if(scope==="admin")assert.equal(link.length+firstParty.length,0);
  else {
    assert.equal(link.length,1);assert.equal(link[0].location,LINK);assert.equal(link[0].target.location,SOURCE);
    assert.equal(firstParty.length,1);assert.equal(firstParty[0],link[0].target);
  }
  const registry=nodes.filter(n=>!n.isLink&&n.location!==SOURCE);
  assert.deepEqual(registry.map(n=>n.location).sort(),Object.keys(expected).sort(),"Installed physical graph differs");
  const hooks={};
  for(const n of registry) {
    const e=expected[n.location];checkPhysicalPackage(n,e,scope);
    const present=Object.fromEntries(["preinstall","install","postinstall"].filter(k=>n.package.scripts?.[k]).map(k=>[k,n.package.scripts[k]]));
    assert.deepEqual(present,e.hooks);if(Object.keys(present).length)hooks[n.name+"@"+n.version]=true;
  }
  assert.deepEqual(hooks,expectedHooks(scope));return nodes;
}
async function activate({tool,root,scope,receipt,out,cache}) {
  assert.equal(process.versions.node,"24.24.0");assert(["admin","client"].includes(scope));
  tool=fs.realpathSync(tool);root=fs.realpathSync(root);
  exact(path.join(tool,"package-lock.json"),LOCKS.tool);
  const before=exact(path.join(root,"package-lock.json"),LOCKS[scope]);
  const evidence=rd(receipt),pkg=rd(path.join(root,"package.json")),lock=rd(path.join(root,"package-lock.json"));
  assert.equal(evidence.rawLockSha256,before);assert.equal(evidence.lockSha256,LOCKS[scope][0]);assert.equal(evidence.scope,scope);
  assert.equal(evidence.mode,"pre-lifecycle");assert.equal(evidence.platform.os,process.platform);assert.equal(evidence.platform.cpu,process.arch);
  if(process.platform==="linux")assert.equal(evidence.platform.libc,process.report.getReport().header.glibcVersionRuntime?"glibc":"musl");
  return withExclusiveReceipt(out, async output => {
    const qr=createRequire(path.join(tool,"package.json")), Arb=qr("@npmcli/arborist"),run=qr("@npmcli/run-script");
    assert.equal(qr("@npmcli/arborist/package.json").version,"10.0.5");assert.equal(qr("@npmcli/run-script/package.json").version,"11.0.1");
    const opt={path:root,cache,offline:true,save:false,audit:false,packageLock:true,binLinks:true,foregroundScripts:true,allowScripts:expectedHooks(scope)};
    const tree=await new Arb(opt).loadActual(),nodes=bindEdges(tree,evidence.packages,scope);
    for(const n of nodes.filter(n=>!n.isLink&&n.location!==SOURCE)) {
      const rec=evidence.packages[n.location],row=lock.packages[n.location];
      assert.equal(fs.realpathSync(n.path),path.join(root,...n.location.split("/")));
      assert.equal(row.integrity,"sha512-"+Buffer.from(rec.archiveSha512,"hex").toString("base64"));
    }
    const originalStages=rootStages(pkg);
    assert.deepEqual(originalStages,["postinstall"]);assert.equal(pkg.scripts.postinstall,"node tooling/apply-compat-patches.cjs");
    if(scope==="client"){
      assert.equal(fs.realpathSync(path.join(root,LINK)),path.join(root,SOURCE));
      for(const [f,dig] of Object.entries(evidence.firstParty.files))assert.equal(h(fs.readFileSync(path.join(root,SOURCE,f))),dig);
    }
    const journal=out+".hooks.jsonl",observer=path.join(__dirname,"observe-app-hook.cjs");
    assert(!process.env.NODE_OPTIONS,"Refuse unreviewed parent Node preload");
    assert.equal(fs.realpathSync(observer),observer);
    fs.writeFileSync(journal,"",{flag:"wx",mode:0o600});
    process.env.CAMPUSEATS_FRONTEND_HOOK_ROOT=root;
    process.env.CAMPUSEATS_FRONTEND_HOOK_EVIDENCE=path.resolve(journal);
    process.env.NODE_OPTIONS="--require="+JSON.stringify(observer);
    const runner=new Arb(opt);
    // npm's actual implementation owns bin linking and lifecycle process execution;
    // do not tolerate install/compile failures, even in an optional development input.
    await runner.rebuild({nodes,handleOptionalFailure:false});
    for(const event of originalStages)await run({path:root,event,args:[],stdio:"inherit"});
    const observedHooks=fs.readFileSync(journal,"utf8").split(/\r?\n/).filter(Boolean).map(line=>JSON.parse(line));
    const expectedIds=["root",...Object.keys(expectedHooks(scope)).map(k=>k.slice(0,k.lastIndexOf("@")))].sort();
    assert.deepEqual(observedHooks.map(h=>h.dependency).sort(),expectedIds,"A required real original hook did not run once");
    for(const e of observedHooks){
      const a=e.dependency==="root"?pkg:rd(path.join(root,"node_modules",e.dependency,"package.json"));
      assert.equal(e.actualPackage,a.name+"@"+a.version);assert.equal(e.node,process.version);
      assert.equal(e.scriptSha256,h(a.scripts[e.event]));
    }
    const patches=rd(path.join(root,"tooling/compat-patches.json"));
    const observed=patches.map(e=>{
      const file=path.join(root,"node_modules",e.package,e.file),version=rd(path.join(root,"node_modules",e.package,"package.json")).version;
      assert.equal(version,e.version);const sha=h(fs.readFileSync(file));assert.equal(sha,e.after,"Source-defined reviewed compatibility patch did not take effect");
      return {package:e.package,version,file:e.file,sha256:sha};
    });
    const native={};
    if(scope==="client"){
      const req=createRequire(path.join(root,"package.json")),es=req("esbuild");assert.equal(es.version,"0.28.2");
      const proof=es.transformSync("export const result: number = 7 * 6;",{loader:"ts",format:"esm"});assert(/result/.test(proof.code));
      native.esbuildTransformSha256=h(proof.code);
    }
    assert.equal(h(fs.readFileSync(path.join(root,"package-lock.json"))),before);
    fs.writeFileSync(output,JSON.stringify({sourceLock:LOCKS[scope][0],rawLockSha256:before,scope,platform:evidence.platform,physicalRegistryPackageCount:Object.keys(evidence.packages).length,firstPartyLink:scope==="client"?LINK:null,dependencyHookOwners:Object.keys(expectedHooks(scope)).sort(),rootLifecycle:originalStages,actualCompatibilityPatches:observed,observedHooks,native}));
    console.log("Executed original frontend lifecycle:",scope,Object.keys(evidence.packages).length,"public paths and",observed.length,"source-defined patches.");
  });
}
if(require.main===module){const [tool,root,scope,receipt,out,cache]=process.argv.slice(2);activate({tool,root,scope,receipt,out,cache}).catch(e=>{console.error(e.message);process.exitCode=1;});}
module.exports={activate,bindEdges,rootStages,checkPhysicalPackage};
