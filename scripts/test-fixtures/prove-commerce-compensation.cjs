"use strict";
// A synthetic Maven owner disappears after the real Redis pause, before its Java finally can undo it.
const {spawn,execFile}=require("node:child_process");
const {randomUUID}=require("node:crypto");
const path=require("node:path");
const {once}=require("node:events");
const {createInterface}=require("node:readline");
const {promisify}=require("node:util");
const {setTimeout:delay}=require("node:timers/promises");
const {requireRuntime}=require("./cluster-worker.cjs");
const run=promisify(execFile);
const entry=path.join(__dirname,"cluster-worker.cjs");
async function main(){
  requireRuntime(process.versions.node);
  if(process.env.RUNNER_ENVIRONMENT!=="github-hosted" || process.env.GITHUB_REPOSITORY!=="WangJinyangX/CampusEats") throw Error("Use the dedicated repository CI runner");
  const owner=randomUUID(), docker=(a)=>run("docker",a,{timeout:12000,encoding:"utf8",windowsHide:true}).then(x=>x.stdout.trim());
  const daemon=await docker(["info","--format","{{.ID}}"]);if(!daemon) throw Error("Missing Docker daemon");
  const child=spawn(process.execPath,[entry],{cwd:__dirname,env:{...process.env,CAMPUSEATS_FIXTURE_OWNER:owner,CAMPUSEATS_FIXTURE_DATABASE:"campus_test",CAMPUSEATS_FIXTURE_TOPOLOGY:"mysql-redis"},stdio:["pipe","pipe","inherit"],windowsHide:true});
  const ended=once(child,"close"), lines=createInterface({input:child.stdout}), abort=AbortSignal.timeout(260000);
  let sawPause=false;
  try{
    const line=await Promise.race([once(lines,"line",{signal:abort}).then(x=>x[0]),ended.then(()=>{throw Error("Owner ended before readiness");})]);
    const c=line.split("\t");if(c.length!==10||c[0]!=="READY"||c[7]!==owner||c[8]!=="campus_test"||c[9]!=="mysql-redis"||!/^[0-9a-f]{64}$/.test(c[6])) throw Error("Unexpected test identity");
    await run(process.execPath,[entry,"--commerce-redis",owner,c[6],"pause"],{timeout:55000,windowsHide:true});
    const stamp=await docker(["inspect","--format",'{{.Id}} {{index .Config.Labels "campuseats.fixture-owner"}} {{.State.Paused}}',c[6]]);
    if(stamp!==c[6]+" "+owner+" true")throw Error("Redis was not really paused under this owner");
    sawPause=true; // Deliberately do not request a resume in this simulated client.
  }finally{
    child.stdin.end();
    const result=await Promise.race([ended.then(x=>x[0]),delay(55000,"timeout",{ref:false})]);
    if(result==="timeout"){child.kill();await Promise.race([ended,delay(10000,null,{ref:false})]);}
    lines.close();
    const audit=await run(process.execPath,[entry,"--verify-retired",owner],{timeout:75000,encoding:"utf8",windowsHide:true});
    if(audit.stdout.trim()!=="RETIRED\t"+owner+"\t3"||await docker(["info","--format","{{.ID}}"])!==daemon||result!==0)throw Error("Paused Commerce owner did not retire cleanly on original daemon");
  }
  if(!sawPause)throw Error("Missing real Redis transition");
  console.log("Commerce lost-owner compensation passed (Redis observed paused; all three resources gone).");
}
main().catch(e=>{console.error(e.message);process.exitCode=1;});
