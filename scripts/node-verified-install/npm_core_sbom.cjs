"use strict";
// A read-only second opinion; never changes the lock, installs a package or clears a gate.
const fs=require("node:fs"),path=require("node:path"),assert=require("node:assert/strict");
const {createRequire}=require("node:module"),{createHash}=require("node:crypto");
const {exact,LOCKS}=require("./frontend_plan.cjs");
const FILES={"sbom-cyclonedx.js":[6002,"d0d52d302b2593688ded664e3990757f9e09e1ace77a894c27e48e171d8f0f4b"],"LICENSE":[9742,"7610d223851f421d315df5e77974f1c68a04b97e02060e5bbbcf13d95e3ca257"]};
const TOOL={vendor:"CampusEats",name:"verified physical npm tree / upstream npm CycloneDX renderer",version:"11.21.3"};
const FIXTURE=["39123e90433ac2fe11696067d9c97c8897500d05700d764905e4b28c45a43b18","cd84c3a4426095aa8415e2c1fe1fb1fc3d4300de621032e801d6d82b0402cce5"];
const digest=x=>createHash("sha256").update(x).digest("hex");
const read=x=>JSON.parse(fs.readFileSync(x));
function boundRoot(tool) {
 tool=fs.realpathSync(tool);exact(path.join(tool,"package-lock.json"),LOCKS.tool);
 const dir=path.join(tool,"official-npm-renderer-11.21.3");
 assert.equal(fs.realpathSync(dir),dir);assert.deepEqual(fs.readdirSync(dir).sort(),Object.keys(FILES).sort());
 for(const [name,[length,sha]] of Object.entries(FILES)){
  const f=path.join(dir,name),b=fs.readFileSync(f);
  assert.equal(fs.realpathSync(f),f);assert.equal(b.length,length);assert.equal(digest(b),sha);
 }
 const renderer=path.join(dir,"sbom-cyclonedx.js"),qr=createRequire(path.join(tool,"package.json")),rr=createRequire(renderer);
 for(const [name,version] of Object.entries({"spdx-expression-parse":"4.0.0","@npmcli/package-json":"8.0.1","npm-package-arg":"14.0.0","ssri":"14.0.0","@npmcli/arborist":"10.0.5","@isaacs/string-locale-compare":"1.1.0"})){
  const home=path.join(tool,"node_modules",...name.split("/"));
  assert.equal(fs.realpathSync(home),home);
  assert.equal(read(path.join(home,"package.json")).version,version);
  const entry=fs.realpathSync(rr.resolve(name));assert.equal(entry,fs.realpathSync(qr.resolve(name)));
  assert(!path.relative(home,entry).startsWith(".."+path.sep) && !path.isAbsolute(path.relative(home,entry)));
 }
 return {renderer,qr};
}
function checkEdge(edge) {
 if(edge.invalid||(!["optional","peerOptional"].includes(edge.type)&&edge.missing))throw Error("Invalid or missing physical dependency: "+edge.name);
}
function compare(oldDoc,newDoc){
 const original=structuredClone(oldDoc),scoped=structuredClone(newDoc);
 for(const [d,tool] of [[original,{vendor:"npm",name:"cli",version:"11.21.3"}],[scoped,TOOL]]){
  assert.equal(d.bomFormat,"CycloneDX");assert.equal(d.specVersion,"1.5");
  assert.match(d.serialNumber,/^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  assert.equal(new Date(d.metadata.timestamp).toISOString(),d.metadata.timestamp);
  assert.deepEqual(d.metadata.tools,[tool]);
  delete d.serialNumber;delete d.metadata.timestamp;delete d.metadata.tools;
 }
 assert(require("node:util").isDeepStrictEqual(scoped,original),"The two original JSON reports differ outside the three allowed generator fields (see restricted originals)");
}
async function build(tool,root,scope,out) {
 assert.equal(process.versions.node,"24.24.0");assert(["admin","client","fixture"].includes(scope));
 root=fs.realpathSync(root);const lock=path.join(root,"package-lock.json"),before=exact(lock,scope==="fixture"?FIXTURE:LOCKS[scope]);
 const {renderer,qr}=boundRoot(tool),Arb=qr("@npmcli/arborist"),sort=qr("@isaacs/string-locale-compare")("en");
 const opt={path:root,forceActual:true,offline:true,ignoreScripts:true,audit:false,save:false,omit:[],include:["dev","optional","peer"],workspacesEnabled:true};
 const tree=await new Arb(opt).loadActual(opt),items=await tree.querySelectorAll(":root,:root *,:extraneous");
 const account=new Set(items.map(n=>n.location));
 for(const node of tree.inventory.values()){
  if(!node.isLink && !account.has(node.location) && !items.some(n=>n.isLink&&n.target===node))throw Error("Unrepresented physical tree node");
 }
 for(const n of items){if(n.extraneous)throw Error("Extraneous physical package"); for(const e of n.edgesOut.values())checkEdge(e);}
 const {cyclonedxOutput}=require(renderer);
 const doc=cyclonedxOutput({npm:{version:TOOL.version},nodes:items.sort((a,b)=>sort(a.location,b.location)),packageType:undefined,packageLockOnly:false});
 assert.deepEqual(doc.metadata.tools,[{vendor:"npm",name:"cli",version:TOOL.version}]);doc.metadata.tools=[TOOL];
 assert.equal(digest(fs.readFileSync(lock)),before);fs.writeFileSync(out,JSON.stringify(doc),{flag:"wx"});
 // Only the two serialized originals are evidence. An optional undefined JS author/description is not a JSON member.
 return read(out);
}
if(require.main===module){
 const [tool,root,scope,out,oldFile]=process.argv.slice(2);
 build(tool,root,scope,out).then(d=>{if(oldFile)compare(read(oldFile),d);console.log("Physical CycloneDX:",scope,d.components.length,"components and",d.dependencies.length,"dependency lists.");}).catch(e=>{console.error(e.message);process.exitCode=1;});
}
module.exports={FILES,TOOL,boundRoot,build,compare,checkEdge};
