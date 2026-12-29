"use strict";
// Explicitly invoked against the same isolated test worker. Never points at daily services.
const { spawn }=require("node:child_process");
const fs=require("node:fs");
const path=require("node:path");
const { randomUUID }=require("node:crypto");
const { setTimeout: delay }=require("node:timers/promises");
const { receipt,requireRuntime }=require("./cluster-worker.cjs");
const worker=path.join(__dirname,"cluster-worker.cjs");
async function exercise(mode) {
  const owner=randomUUID(), file=receipt(owner);
  const p=spawn(process.execPath,[worker,...(mode==="unhealthy"?["--self-test-unhealthy-redis"]:[])],
    {cwd:__dirname,env:{...process.env,CAMPUSEATS_FIXTURE_OWNER:owner},stdio:["pipe","pipe","pipe"],windowsHide:true});
  let out="",err="";p.stdout.on("data",x=>{out+=x.toString();});p.stderr.on("data",x=>{err+=x.toString();});
  let done=false, code=null, cancelSent=false;
  const exit=new Promise((resolve,reject)=>{p.once("error",reject);p.once("close",x=>{code=x;done=true;resolve();});});
  const deadline=Date.now()+240_000;
  try {
    while(!done && Date.now()<deadline) {
      if(mode==="cancel" && !cancelSent && fs.existsSync(file) && /^container\t/m.test(fs.readFileSync(file,"utf8"))) {
        cancelSent=true; p.stdin.end();
      }
      await delay(200);
    }
    if(!done) throw Error("Fault worker timed out");
    await exit;
    const rows=fs.existsSync(file)?fs.readFileSync(file,"utf8").trim().split(/\r?\n/):[];
    const n=rows.filter(r=>r.startsWith("container\t")).length;
    if(code===0 || out.includes("READY\t") || !rows.some(r=>r.startsWith("reaper\t")) ||
       (mode==="cancel" && (!cancelSent || n!==1)) || (mode==="unhealthy" && (n!==2 || !/unhealthy|not healthy|health check/i.test(err)))) {
       throw Error(mode+" did not reach the expected owned fixture failure: exit="+code+" containers="+n+"; "+err.slice(-240));
    }
    console.log("EXPECTED-FAULT",mode,owner,n);
  } finally {
    if(!done){p.stdin.end(); if(!await Promise.race([exit.then(()=>true),delay(15_000).then(()=>false)])) {p.kill(); await exit;} }
    const q=spawn(process.execPath,[worker,"--verify-retired",owner],{cwd:__dirname,stdio:"inherit",windowsHide:true});
    const audit=await new Promise((resolve,reject)=>{q.once("error",reject);q.once("close",resolve);});
    if(audit!==0) throw Error(mode+" left resources or had no valid ownership evidence");
  }
}
(async()=>{requireRuntime(process.versions.node);await exercise("cancel");await exercise("unhealthy");})()
.catch(e=>{console.error(e.message);process.exitCode=1;});
