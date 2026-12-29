"use strict";
// Plan only: no install, no script execution, no mutation, and no network calls.
// npm's maintained Arborist owns resolution/peers; classify only its real locked graph.
const fs = require("node:fs");
const path = require("node:path");
const { createHash } = require("node:crypto");
const { createRequire } = require("node:module");
const assert = require("node:assert/strict");
const sha = (bytes) => createHash("sha256").update(bytes).digest("hex");
const LOCKS = {
  admin: ["c03dfd6f9d05ec4412aa57861bd7a259e82f28c16bcb64ce54f73510c6e4a8d7","c372d3cc487981e89c8b340dcf10c2af48afcbce7036b74138e2fcbe01a58e7f"],
  client: ["8283bfb2d8f359c22d2c01d06aec6d14c81c8e42f131581ca49ccdd673a01028","01cbe9c3c43e2721db1bbad989cbb5ceec754343894ea37fb8deb52d457ee319"],
  tool: ["3513531b435d808ab09a2f9bd125535405b0fbfa2debdb10ec48205f9ec9e1d7","1c8447e39fad7a89c86b7c7ef50c54dca3912063da26cb582ef717d3462cf538"],
};
const LINK="node_modules/fast-glob", SOURCE="tooling/fast-glob-compat";
const FILES={
  "index.cjs":"4fd01835a1acebd13e1ef973f731abec7dc7c13aa687f57a79645bac65efc209",
  "package.json":"9dd73dff1f598a8ec2d4c6d067c5fd10fcf76c008aea7b24d45a289096f69c4b",
  "watch.cjs":"7581acdda791f813b8c3f4021b210b10c99f7f9fdd75bd3cf50eabf367cd887a",
};
function exact(p,hashes) {
  const b=fs.readFileSync(p),raw=sha(b);
  assert(hashes.includes(raw) && sha(Buffer.from(b.toString("utf8").replace(/\r\n/g,"\n")))===hashes[0],"Unknown release lock bytes");
  return raw;
}
function owned(root,scope) {
  if(scope!=="client")return null;
  const src=path.join(root,SOURCE);
  assert.equal(fs.realpathSync(src),src,"Unexpected linked source directory");
  assert.deepEqual(fs.readdirSync(src).sort(),Object.keys(FILES).sort());
  const files={};
  for(const [relative,expected] of Object.entries(FILES)) {
    const f=path.join(src,relative);
    assert(fs.lstatSync(f).isFile() && fs.realpathSync(f)===f,"Invalid first-party source member");
    const b=fs.readFileSync(f), lf=Buffer.from(b.toString("utf8").replace(/\r\n/g,"\n"));
    assert.equal(sha(lf),expected,"Changed reviewed local source");
    assert(b.equals(lf)||b.equals(Buffer.from(lf.toString("utf8").replace(/\n/g,"\r\n"))),"Mixed or altered source text");
    files[relative]=sha(b);
  }
  return {link:LINK,target:SOURCE,files};
}
function graph(virtual,checks,scope,platform) {
  if(!((platform.os==="linux" && ["glibc","musl"].includes(platform.libc))||(platform.os==="win32"&&!platform.libc)) || platform.cpu!=="x64")
    throw Error("Unsupported frontend target");
  const live=new Set(),blocked=new Set(),optionalPeerMissing=[],targetLinks=new Set();
  function visit(n) {
    if(live.has(n.location))return;
    live.add(n.location);
    if(n.isLink) {
      if(scope!=="client"||n.location!==LINK||n.target.location!==SOURCE)throw Error("Unexpected local link");
      targetLinks.add(n.location);
      visit(n.target); return;
    }
    for(const e of n.edgesOut.values()) {
      if(!e.to) {
        if(e.type==="peerOptional"){optionalPeerMissing.push([n.location,e.name,e.spec]);continue;}
        throw Error("Missing required graph edge "+e.name);
      }
      if(!e.valid)throw Error("Invalid dependency/peer "+e.name);
      try {checks.checkPlatform(e.to.target.package,false,platform);}
      catch(err) {
        if(err.code!=="EBADPLATFORM"||!e.optional||!e.to.optional)throw err;
        blocked.add(e.to.location); continue;
      }
      visit(e.to);
    }
  }
  visit(virtual); live.delete("");
  const all=[...virtual.inventory.values()].filter(n=>!n.isRoot), omitted=all.filter(n=>!live.has(n.location));
  const accounted=new Set();
  function optionalSubtree(n) {
    if(live.has(n.location)||accounted.has(n.location))return;
    accounted.add(n.location);
    for(const e of n.edgesOut.values())if(e.to)optionalSubtree(e.to);
  }
  for(const loc of blocked){const n=virtual.inventory.get(loc);assert(n);optionalSubtree(n);}
  if(omitted.some(n=>!n.optional||!accounted.has(n.location)))throw Error("Unexplained omitted dependency");
  assert.deepEqual([...targetLinks].sort(),scope==="client"?[LINK]:[]);
  const publicPath=(k)=>k.startsWith("node_modules/")||(scope==="client"&&k.startsWith(SOURCE+"/node_modules/"));
  for(const loc of live)if(!publicPath(loc)&&!(scope==="client"&&loc===SOURCE))throw Error("Unapproved local source "+loc);
  return {physicalPaths:[...live].filter(k=>publicPath(k)&&k!==LINK).sort(),
    inactivePaths:omitted.map(n=>n.location).sort(),optionalPeerMissing:optionalPeerMissing.sort(),
    declaredPaths:all.length,localPaths:[...targetLinks].sort()};
}
function currentPlatform() {
  return {os:process.platform,cpu:process.arch,...(process.platform==="linux"?{libc:process.report.getReport().header.glibcVersionRuntime?"glibc":"musl"}:{})};
}
async function plan(toolArg,rootArg,scope,platform=currentPlatform()) {
  assert.equal(process.versions.node,"24.24.0");assert(["admin","client"].includes(scope));
  const tool=fs.realpathSync(toolArg),root=fs.realpathSync(rootArg);
  exact(path.join(tool,"package-lock.json"),LOCKS.tool);
  const requireTool=createRequire(path.join(tool,"package.json"));
  assert.equal(requireTool("@npmcli/arborist/package.json").version,"10.0.5");
  const Arb=requireTool("@npmcli/arborist"),checks=requireTool("npm-install-checks");
  const raw=exact(path.join(root,"package-lock.json"),LOCKS[scope]);
  const project=JSON.parse(fs.readFileSync(path.join(root,"package.json"))),lock=JSON.parse(fs.readFileSync(path.join(root,"package-lock.json")));
  for(const k of ["name","version","dependencies","devDependencies","optionalDependencies"])assert.deepEqual(project[k],lock.packages[""][k],"Root manifest: "+k);
  const source=owned(root,scope);
  const v=await new Arb({path:root,offline:true,save:false,audit:false,packageLock:true}).loadVirtual();
  return {scope,platform,lockSha256:LOCKS[scope][0],rawLockSha256:raw,source,...graph(v,checks,scope,platform)};
}
if(require.main===module) {
  const [tool,root,scope,out]=process.argv.slice(2);
  plan(tool,root,scope).then(v=>fs.writeFileSync(out,JSON.stringify(v),{flag:"wx"})).catch(e=>{console.error(e.message);process.exitCode=1;});
}
module.exports={plan,graph,owned,exact,LOCKS,LINK,SOURCE};
