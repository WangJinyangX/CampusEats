"use strict";
const {test}=require("node:test"),assert=require("node:assert/strict");
const fs=require("node:fs"),path=require("node:path"),os=require("node:os"),cp=require("node:child_process");
const observe=path.join(__dirname,"observe-native-launch.cjs");
function retireFreshTestDir(base) {
  const real=fs.realpathSync(base);
  assert(!fs.lstatSync(base).isSymbolicLink() && path.dirname(real)===fs.realpathSync(os.tmpdir()));
  assert(/^campus-gyp-(probe|fallback)-[a-zA-Z0-9]+$/.test(path.basename(real)));
  fs.rmSync(real,{recursive:true,force:true});
}
test("observes only bound script entry and lifecycle owner, not private environment or arguments",()=>{
 const tmp=fs.mkdtempSync(path.join(os.tmpdir(),"campus-gyp-probe-"));
 // All paths below are freshly generated synthetic test-only entries.
 try {
  const pkg=path.join(tmp,"node_modules","ssh2");fs.mkdirSync(pkg,{recursive:true});const entry=path.join(pkg,"install.js");
  fs.writeFileSync(entry,"process.exitCode=0;");const out=path.join(tmp,"r.jsonl"); fs.writeFileSync(out,"");
  const env={...process.env,CAMPUSEATS_NATIVE_RECEIPT:out,CAMPUSEATS_NATIVE_ROOT:tmp,CAMPUSEATS_NATIVE_TOOL:tmp,npm_package_json:path.join(pkg,"package.json"),PRIVATE_TEST_CANARY:"omit-this-unique-canary"};
  const s=cp.spawnSync(process.execPath,["--require",observe,entry,"not-a-receipt-argument"],{env,encoding:"utf8"});
  assert.equal(s.status,0,s.stderr);const rec=fs.readFileSync(out,"utf8");assert(!rec.includes("canary")&&!rec.includes("not-a-receipt")&&!rec.includes(tmp));
  const v=JSON.parse(rec);assert.equal(v.kind,"ssh2:install");assert.equal(v.role,"ssh2");assert.equal(v.abi,process.versions.modules);assert.match(v.entrySha256,/^[0-9a-f]{64}$/);
 } finally {retireFreshTestDir(tmp);}
});
test("rejects a node-gyp resolver fallback outside the fixed helper",()=>{
 const tmp=fs.mkdtempSync(path.join(os.tmpdir(),"campus-gyp-fallback-"));
 try {
  const bin=path.join(tmp,"unrelated","node-gyp","bin");fs.mkdirSync(bin,{recursive:true});
  const entry=path.join(bin,"node-gyp.js");fs.writeFileSync(entry,"process.exitCode=0;");
  const out=path.join(tmp,"r.jsonl"),env={...process.env,CAMPUSEATS_NATIVE_RECEIPT:out,CAMPUSEATS_NATIVE_ROOT:tmp,CAMPUSEATS_NATIVE_TOOL:tmp};
  const s=cp.spawnSync(process.execPath,["--require",observe,entry],{env,encoding:"utf8"});
  assert.notEqual(s.status,0);assert.match(s.stderr,/unreviewed Node GYP executable/);assert(!fs.existsSync(out));
 } finally {retireFreshTestDir(tmp);}
});
