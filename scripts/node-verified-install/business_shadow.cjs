"use strict";
// Side-by-side on an ephemeral Linux runner. No replacement of npm's existing controls.
const assert = require("node:assert/strict"), fs = require("node:fs"), path = require("node:path");
const {createRequire} = require("node:module");
const {createHash} = require("node:crypto");
const {exact,LOCKS,LINK,SOURCE} = require("./frontend_plan.cjs");
const {readFixedRegular,withExclusiveReceipt} = require("./fixed_io.cjs");
const steps={admin:["test:toolchain","build"],client:["test:toolchain","typecheck","build:h5","build:mp-weixin"]};
const hash=b=>createHash("sha256").update(b).digest("hex");
function assertSource(root,scope){
  assert(Object.hasOwn(steps,scope));assert.equal(process.versions.node,"24.24.0");
  exact(path.join(root,"package-lock.json"),LOCKS[scope]);assert.equal(fs.realpathSync(root),root);
}
async function snapshot(tool,root,scope){
  assertSource(root,scope);exact(path.join(tool,"package-lock.json"),LOCKS.tool);
  const r=createRequire(path.join(tool,"package.json"));assert.equal(r("@npmcli/arborist/package.json").version,"10.0.5");
  const Arb=r("@npmcli/arborist"),tree=await new Arb({path:root,forceActual:true,offline:true,save:false,audit:false}).loadActual({forceActual:true});
  const items=[];
  for(const n of tree.inventory.values()){
    if(n.isRoot)continue; assert(!n.extraneous);
    const target=n.isLink?n.target:n;
    if(n.isLink){assert.equal(scope,"client");assert.equal(n.location,LINK);assert.equal(target.location,SOURCE);}
    for(const e of n.edgesOut.values()){assert(!e.invalid);if(e.missing)assert(["optional","peerOptional"].includes(e.type));}
    const manifest=readFixedRegular(path.join(target.realpath,"package.json"));
    items.push([n.location,n.name,target.packageName,target.version,n.isLink?target.location:null,hash(manifest)]);
  }
  const packages=items.sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
  const compilerEdges=scope==="client"?require("./compiler_edges.cjs").verifyCompilerEdges(tree,root):[];
  return {packages,compilerEdges};
}
async function originalScripts(tool,root,scope){
  assertSource(root,scope);exact(path.join(tool,"package-lock.json"),LOCKS.tool);
  const r=createRequire(path.join(tool,"package.json")),run=r("@npmcli/run-script");
  assert.equal(r("@npmcli/run-script/package.json").version,"11.0.1");
  const pkg=JSON.parse(readFixedRegular(path.join(root,"package.json")));
  for(const event of steps[scope]){assert(pkg.scripts[event]);await run({path:root,event,args:[],stdio:"inherit"});}
}
async function main(){
  const [action,tool,root,scope,file]=process.argv.slice(2);
  if(action==="reference"){
    assert.equal(scope,"client");assertSource(root,scope);
    require("./compiler_edges.cjs").verifyOfficialListing(root,JSON.parse(readFixedRegular(file)));return;
  }
  if(action==="scripts"){await originalScripts(tool,root,scope);return;}
  const rows=await snapshot(tool,root,scope);
  if(action==="record")await withExclusiveReceipt(file,async fd=>fs.writeFileSync(fd,JSON.stringify(rows)));
  else if(action==="compare")assert.deepEqual(rows,JSON.parse(readFixedRegular(file)));
  else throw Error("Unknown private comparison operation");
}
if(require.main===module)main().catch(()=>{console.error("Frontend tree or business command did not match.");process.exitCode=1;});
module.exports={steps};
