"use strict";
const fs=require("node:fs"),path=require("node:path"),os=require("node:os");
const {createHash}=require("node:crypto"),{execFileSync}=require("node:child_process"),assert=require("node:assert/strict");
const hash=(p)=>createHash("sha256").update(fs.readFileSync(p)).digest("hex");
function command(name,envpath) {
 for (const dir of envpath.split(path.delimiter).filter(x=>path.isAbsolute(x))) {
  let f=path.join(dir,name); try {fs.accessSync(f,fs.constants.X_OK);f=fs.realpathSync(f);if(fs.statSync(f).isFile())return f;}catch{}
 } throw Error("Required native compiler tool absent: "+name);
}
function quote(text){return "'"+text.replaceAll("'","'\\''")+"'";}
function prepare(root,tool,nodeprefix,requireTool) {
 assert.equal(process.platform,"linux");
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),"campuseats-gyp-run-")), hooks=path.join(dir,"hooks.jsonl"), commands=path.join(dir,"commands.txt");
 for(const file of [hooks,commands])fs.writeFileSync(file,"",{flag:"wx",mode:0o600});
 const orig=process.env.PATH, meta={};const scripts=path.join(dir,"compilers");fs.mkdirSync(scripts,{mode:0o700});
 for(const name of ["cc","c++","make","python3"]) {
  const target=command(name,orig);
  meta[name]={sha256:hash(target),version:execFileSync(target,["--version"],{encoding:"utf8"}).split("\n")[0]};
  const wrapper=path.join(scripts,name);
  fs.writeFileSync(wrapper,"#!/bin/sh\n"+"printf '%s\\n' "+quote(name)+" >> "+quote(commands)+"\nexec "+quote(target)+' "$@"\n',{flag:"wx",mode:0o700});
  if(name==="cc")process.env.CC=wrapper;if(name==="c++")process.env.CXX=wrapper;
  if(name==="python3") {process.env.PYTHON=wrapper;process.env.NODE_GYP_FORCE_PYTHON=wrapper;}
 }
 assert(!process.env.NODE_OPTIONS,"Foreign Node preload options change the fixture evidence");
 const pre=fs.realpathSync(path.join(__dirname,"observe-native-launch.cjs"));
 process.env.NODE_OPTIONS="--require="+JSON.stringify(pre);
 process.env.CAMPUSEATS_NATIVE_RECEIPT=hooks;process.env.CAMPUSEATS_NATIVE_ROOT=root;process.env.CAMPUSEATS_NATIVE_TOOL=tool;
 const pinned=requireTool.resolve("node-gyp/bin/node-gyp.js");
 assert.equal(fs.realpathSync(pinned),path.join(tool,"node_modules/node-gyp/bin/node-gyp.js"));
 assert.equal(requireTool("node-gyp/package.json").version,"13.2.0");
 assert.equal(requireTool("@npmcli/node-gyp/package.json").version,"6.0.0");
 // The npmcli helper is a JS library for detection and the default script; the
 // executable it supervises is node-gyp, not the dependency's name on PATH.
 const probe=requireTool("@npmcli/node-gyp");
 assert.equal(probe.defaultGypInstallScript,"node-gyp rebuild");
 process.env.npm_config_node_gyp=pinned;
 process.env.PATH=scripts+path.delimiter+path.dirname(process.execPath)+path.delimiter+orig;
 const includes=path.join(nodeprefix,"include/node"),headers={};
 for(const name of ["node.h","node_version.h","common.gypi","config.gypi"])headers[name]=hash(path.join(includes,name));
 const ver=fs.readFileSync(path.join(includes,"node_version.h"),"utf8");
 for(const [macro,v] of [["MAJOR",24],["MINOR",24],["PATCH",0]])assert(new RegExp("#\\s*define\\s+NODE_"+macro+"_VERSION\\s+"+v+"\\b").test(ver));
 return {close() {
  const observed=fs.readFileSync(hooks,"utf8").split("\n").filter(Boolean).map(JSON.parse);
  const fixed=hash(pinned);
  for(const [kind,role] of [["cpu-features:install","cpu-features"],["ssh2:install","ssh2"],["protobufjs:postinstall","protobufjs"],["locked-node-gyp","cpu-features"],["locked-node-gyp","ssh2"]]){
   assert(observed.some(x=>x.kind===kind&&x.role===role&&x.abi===process.versions.modules&&(kind!=="locked-node-gyp"||x.entrySha256===fixed)),"Missing actual launch for "+kind+" / "+role);
  }
  const calls=fs.readFileSync(commands,"utf8").trim().split("\n").filter(Boolean);
  assert(calls.includes("c++")&&calls.includes("make")&&calls.includes("python3"),"Actual native build lacked compiler, make, or Python");
  return {nodeAbi:process.versions.modules,headers,tools:meta,invocations:Object.fromEntries(Object.keys(meta).map(k=>[k,calls.filter(x=>x===k).length])),
    npmcliGypLibrary:{version:"6.0.0",entrySha256:hash(requireTool.resolve("@npmcli/node-gyp"))},
    actualLockedGyp:{version:"13.2.0",entrySha256:fixed},hooksAndGyp:observed};
 }};
}
module.exports={prepare};
