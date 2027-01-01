"use strict";
const { randomUUID, createHash } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { execFile } = require("node:child_process");
const { promisify } = require("node:util");
const { setTimeout: delay } = require("node:timers/promises");
const run = promisify(execFile);
const EXPECTED_NODE = "24.24.0";
const OWNER = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const ID = /^[0-9a-f]{64}$/;
const receiptDir = path.resolve(__dirname, "../../campuseats-server/target/fixture-owners");
function fixtureDatabase(value) {
  if (typeof value !== "string" || !/^[a-z][a-z0-9_]{0,47}$/.test(value)) throw Error("Invalid synthetic fixture database name");
  return value;
}
function fixtureProfile(database, topology) {
  const db=fixtureDatabase(database);
  const baseline = db === "redis_failure_test" ? "redis-fault-network" : db === "test" ? "mysql-root" : ["storage_test","refund_contract_test"].includes(db) ? "mysql" : "mysql-redis";
  if(topology !== baseline) throw Error("Topology differs from the synthetic suite's database contract");
  return { root: baseline === "mysql-root", capped: baseline !== "mysql", redis: baseline === "mysql-redis" };
}
function requireRuntime(actual) {
  if(actual !== EXPECTED_NODE) throw Error("Use the project's pinned Node "+EXPECTED_NODE);
}
function receipt(ownerId) {
  if(!OWNER.test(ownerId)) throw Error("Invalid fixture owner");
  return path.join(receiptDir, ownerId+".tsv");
}
async function docker(args) {
  const { stdout } = await run("docker", args, { encoding: "utf8", timeout: 12_000, windowsHide: true });
  return stdout.trim();
}

const { GenericContainer, Network, Wait, getReaper, getContainerRuntimeClient } = require("testcontainers");
const { MySqlContainer } = require("@testcontainers/mysql");

const suite = "cluster-coordination";
const owner = process.env.CAMPUSEATS_FIXTURE_OWNER || randomUUID();
const owned = [];
let ownedNetwork;
const proxyRef="campuseats-fixture/toxiproxy:2.13.0-go1.27.5-r2";
function readMaintainedFixtureReceipt(receiptPath) {
  // This receipt is only used on the hosted Linux fixture path. Open the final
  // component without following symlinks; every content read uses this one FD.
  const noFollow=fs.constants.O_NOFOLLOW;
  if(!Number.isInteger(noFollow)||noFollow===0)throw Error("Maintained fixture receipt no-follow support is unavailable");
  const fd=fs.openSync(receiptPath,fs.constants.O_RDONLY|noFollow);
  try {
    const before=fs.fstatSync(fd,{bigint:true});
    const same=(a,b)=>["dev","ino","mode","nlink","size","mtimeNs","ctimeNs"].every(k=>a[k]===b[k]);
    const named=fs.lstatSync(receiptPath,{bigint:true});
    if(!before.isFile()||before.nlink!==1n||before.size<1n||before.size>32768n||!named.isFile()||
       !same(before,named)||fs.realpathSync(receiptPath)!==receiptPath)throw Error("Invalid maintained fixture receipt");
    const raw=Buffer.alloc(Number(before.size));
    for(let offset=0;offset<raw.length;){
      const n=fs.readSync(fd,raw,offset,raw.length-offset,offset);
      if(n<=0)throw Error("Incomplete maintained fixture receipt");
      offset+=n;
    }
    if(fs.readSync(fd,Buffer.alloc(1),0,1,raw.length)!==0)throw Error("Changed maintained fixture receipt length");
    const after=fs.fstatSync(fd,{bigint:true});
    const retained=fs.lstatSync(receiptPath,{bigint:true});
    if(!same(before,after)||!same(after,retained)||!retained.isFile()||fs.realpathSync(receiptPath)!==receiptPath)throw Error("Changed maintained fixture receipt identity");
    return raw;
  } finally {fs.closeSync(fd);}
}
async function fixtureDBBindings() {
  // Local developer behavior is unchanged. Hosted CI uses the actual same-run maintained pair.
  if(process.env.GITHUB_ACTIONS!=="true")return {mysql:{ref:"mysql:8.4"},redis:{ref:"redis:7.4-alpine"}};
  const root=path.resolve(__dirname,"../..");
  if(process.env.RUNNER_ENVIRONMENT!=="github-hosted"||process.env.GITHUB_REPOSITORY!=="WangJinyangX/CampusEats"||!process.env.GITHUB_WORKSPACE||fs.realpathSync(process.env.GITHUB_WORKSPACE)!==fs.realpathSync(root)||!/^[a-f0-9]{40}$/.test(process.env.GITHUB_SHA||""))throw Error("Missing hosted fixture candidate identity");
  const receiptPath=path.join(root,".local/security/resolved/maintained-db-fixture-build/built.json");
  const raw=readMaintainedFixtureReceipt(receiptPath);if(createHash("sha256").update(raw).digest("hex")!==process.env.CAMPUSEATS_FIXTURE_DB_RECEIPT_SHA256)throw Error("Changed maintained fixture receipt");
  const built=JSON.parse(raw);
  if(built.format!=="campuseats-maintained-db-fixture-pair-v1"||built.source!==process.env.GITHUB_SHA||built.run!==process.env.GITHUB_RUN_ID||built.attempt!==process.env.GITHUB_RUN_ATTEMPT||built.daemon!==await docker(["info","--format","{{.ID}}"] )||!Array.isArray(built.images)||built.images.length!==2)throw Error("Maintained DB fixture does not belong to this runner/source");
  const result={};
  for(const name of ["mysql","redis"]){
    const rows=built.images.filter(r=>r.service===name);if(rows.length!==1)throw Error("Missing unique maintained DB fixture");
    const r=rows[0],ref=`campuseats-${name}:v1`,config=r.finalConfig;
    if(!/^sha256:[a-f0-9]{64}$/.test(config)||config!==process.env[`CAMPUSEATS_FIXTURE_${name.toUpperCase()}_CONFIG`]||r.source!==built.source||r.platform!=="linux/amd64"||!Array.isArray(r.finalDiffIds)||!r.finalDiffIds.length||r.finalDiffIds.some(x=>!/^sha256:[a-f0-9]{64}$/.test(x)))throw Error("Unbound maintained DB fixture config");
    const current=(await docker(["image","inspect","--format",'{{.Id}}|{{.Os}}|{{.Architecture}}|{{json .RootFS.Layers}}|{{index .Config.Labels "org.opencontainers.image.revision"}}',ref])).split("|");
    if(current.length!==5||current[0]!==config||current[1]!=="linux"||current[2]!=="amd64"||JSON.stringify(JSON.parse(current[3]))!==JSON.stringify(r.finalDiffIds)||current[4]!==built.source)throw Error("Maintained fixture tag differs from actual early build");
    result[name]={ref,config};
  }
  return result;
}
function bindMaintainedFixture(builder,expected) {
  if(!expected.config)return builder;
  // This exact tag was already inspected on this isolated engine; no refresh pull.
  builder.campusExpectedConfig=expected.config;
  return builder.withPullPolicy({shouldPull:()=>"never"});
}

// Only the maintained, exact hosted MySQL fixture that already passed the
// original owner/config/port proof may be diagnosed after its existing wait
// rejects. No actual wait/probe adjustment, image pull, retry or cleanup change.
const mysqlFailureCategories=[
  ["client-or-probe-command-missing", /(?:\bmysql\b|\bgrep\b)\s*:\s*(?:command )?not found|executable file not found|command not found/i],
  ["connection-unavailable", /can.t connect to (?:local )?mysql server|\b(?:ERROR\s+)?200[23]\b|connection refused|connection reset/i],
  ["authentication", /access denied for user|\bERROR\s+1045\b|authentication plugin/i],
  ["database-missing", /unknown database|\bERROR\s+1049\b/i],
  ["tls", /ssl connection error|tls error|certificate verification/i],
  ["library-loader", /error while loading shared libraries|symbol lookup error|\bGLIBC_[0-9]|undefined symbol/i],
  ["permissions", /permission denied|operation not permitted/i],
  ["timeout", /timed?\s*out|timeout|context deadline exceeded/i],
  ["server-initialization", /initializing database|initializing of server|database files initialized|mysql init process/i],
  ["server-ready", /ready for connections/i],
  ["server-failure", /unknown (?:option|variable)|\baborting\b|initialization (?:failed|error)|fatal error/i],
  ["memory-pressure", /out of memory|oom.?kill/i]
];
function classifyMysqlFailureText(text) {
  if(typeof text!=="string"||text.length>8192)return ["unavailable"];
  if(!text.trim())return ["empty"];
  const labels=mysqlFailureCategories.filter(([,pattern])=>pattern.test(text)).map(([label])=>label);
  return labels.length?labels:["unclassified"];
}
function fixedExitCode(value) {return Number.isInteger(value)&&value>=-1&&value<=255?value:null;}
function projectOwnedMysqlHealth(value,id,expectedConfig,expectedOwner) {
  const schema="campuseats-maintained-mysql-failed-health-v1";
  if(!ID.test(id)||!/^sha256:[a-f0-9]{64}$/.test(expectedConfig)||!OWNER.test(expectedOwner)||
     !value||value.id!==id||value.image!==expectedConfig||value.owner!==expectedOwner)return {schema,available:false,reason:"identity-unbound"};
  const state=["created","running","paused","restarting","removing","exited","dead"].includes(value.state)?value.state:"unknown";
  const health=value.health;
  const healthStatus=["starting","healthy","unhealthy"].includes(health?.Status)?health.Status:(health==null?"absent":"unknown");
  const log=Array.isArray(health?.Log)?health.Log:null;
  const healthChecks=log===null?null:log.slice(-5).map(item=>({exitCode:fixedExitCode(item?.ExitCode),categories:classifyMysqlFailureText(item?.Output)}));
  return {schema,available:true,actualOwnContainerBound:true,state,exitCode:fixedExitCode(value.exitCode),
    oomKilled:typeof value.oomKilled==="boolean"?value.oomKilled:null,
    stateErrorCategories:classifyMysqlFailureText(value.stateError),healthStatus,
    failingStreak:Number.isInteger(health?.FailingStreak)&&health.FailingStreak>=0&&health.FailingStreak<=1000000?health.FailingStreak:null,
    healthChecks,healthCheckCount:log===null?null:log.length};
}
async function observeFailedOwnedMysql(builder,expectedConfig) {
  const schema="campuseats-maintained-mysql-failed-health-v1";
  const id=builder.campusObservedMysqlId;
  let projection={schema,available:false,reason:"identity-unbound"};
  if(ID.test(id||"")&&/^sha256:[a-f0-9]{64}$/.test(expectedConfig||"")&&OWNER.test(owner)){
    try {
      // Read only this already verified own container, never Config.Env, mounts,
      // data, credentials, arbitrary logs or an unrelated image.
      const format='{"id":{{json .Id}},"image":{{json .Image}},"owner":{{json (index .Config.Labels "campuseats.fixture-owner")}},"state":{{json .State.Status}},"exitCode":{{json .State.ExitCode}},"oomKilled":{{json .State.OOMKilled}},"stateError":{{json .State.Error}},"health":{{json .State.Health}}}';
      const {stdout}=await run("docker",["container","inspect","--format",format,id],{encoding:"utf8",timeout:5000,maxBuffer:65536,windowsHide:true});
      projection=projectOwnedMysqlHealth(JSON.parse(stdout),id,expectedConfig,owner);
    } catch {projection={schema,available:false,reason:"own-inspect-unavailable"};}
  }
  // Only the bounded fixed projection, not ID/owner/path or native output.
  process.stderr.write(JSON.stringify(projection)+"\n");
}
function observeFailedHealthWait(strategy,observe) {
  // Decorate this one new strategy instance, not the SDK or global prototype.
  // The exact original invocation, this/args, return value and error are kept.
  const original=strategy.waitUntilReady;
  if(typeof original!=="function")return strategy;
  try {
    strategy.waitUntilReady=async function(...args){
      try {return await original.apply(this,args);}
      catch(error){try{await observe();}catch{}throw error;}
    };
  } catch {} // diagnostic support cannot change startup qualification
  return strategy;
}
function mysqlFixtureHealthWait(builder,expected) {
  const original=Wait.forHealthCheck();
  if(!expected.config||expected.ref!=="campuseats-mysql:v1"||process.env.GITHUB_ACTIONS!=="true")return original;
  builder.campusObserveOwnedMysql=true;
  return observeFailedHealthWait(original,()=>observeFailedOwnedMysql(builder,expected.config));
}

let ending = false;
let stopping;
const labels = { "campuseats.test-suite": suite, "campuseats.fixture-owner": owner };
const timeout = 120_000;
function logOwned(kind,id) {
  if(!ID.test(id)) throw Error("Invalid fixture container ID");
  fs.appendFileSync(receipt(owner),[kind,id].join("\t")+"\n",{encoding:"utf8"});
}
// This command observes only our UUID plus the exact IDs previously observed on
// the same Docker CLI while alive. It never removes or stops another resource.
function commerceRedisIdentity(ownerId,id,action,rows) {
  if (!OWNER.test(ownerId) || !ID.test(id) || !["pause","unpause"].includes(action)) throw Error("Invalid Commerce Redis action");
  if (rows.length !== 4 || rows[0] !== ["owner",ownerId,EXPECTED_NODE,"campus_test"].join("\t")
      || !/^reaper\t[a-f0-9]{64}$/.test(rows[1]) || !/^container\t[a-f0-9]{64}$/.test(rows[2])
      || rows[3] !== "container\t"+id || new Set(rows.slice(1).map(x=>x.split("\t")[1])).size !== 3) {
    throw Error("Only the identified Redis of this live Commerce test can be paused");
  }
}
async function setCommerceRedisPaused(ownerId,id,action) {
  const rows=fs.readFileSync(receipt(ownerId),"utf8").trim().split(/\r?\n/);
  commerceRedisIdentity(ownerId,id,action,rows);
  const fmt='{{.Id}} {{index .Config.Labels "campuseats.fixture-owner"}} {{.State.Running}} {{.State.Paused}}';
  const state=()=>docker(["container","inspect","--format",fmt,id]);
  const stamp=id+" "+ownerId+" true ";
  const paused=action==="pause";
  if(await state() !== stamp+(!paused)) throw Error("Unexpected isolated Redis before transition");
  await docker([action,id]);
  if(await state() !== stamp+paused) throw Error("Isolated Redis transition unconfirmed");
}
function linkedRedisIdentity(ownerId, alias, id, verb, rows) {
  if(!OWNER.test(ownerId)||!ID.test(id)||!["control","cache"].includes(alias)||!["DBSIZE","FLUSHDB"].includes(verb)) throw Error("Invalid isolated Redis operation");
  if(rows.length!==7 || rows[0]!==["owner",ownerId,EXPECTED_NODE,"redis_failure_test"].join("\t")
    || !/^reaper\t[a-f0-9]{64}$/.test(rows[1]) || !/^network\t[a-f0-9]{64}$/.test(rows[3])
    || ![2,4,5,6].every(i=>/^container\t[a-f0-9]{64}$/.test(rows[i]))
    || new Set(rows.slice(1).map(x=>x.split("\t")[1])).size!==6 || rows[alias==="control"?4:5]!=="container\t"+id) {
    throw Error("Replica is not the proven control/cache of this isolated test");
  }
}
async function linkedRedisCommand(ownerId,alias,id,verb) {
  linkedRedisIdentity(ownerId,alias,id,verb,fs.readFileSync(receipt(ownerId),"utf8").trim().split(/\r?\n/));
  const fmt='{{.Id}} {{index .Config.Labels "campuseats.fixture-owner"}} {{index .Config.Labels "campuseats.fixture-service"}} {{.State.Running}}';
  if(await docker(["container","inspect","--format",fmt,id]) !== [id,ownerId,alias,"true"].join(" ")) throw Error("Live Redis identity mismatch");
  const out=await docker(["exec","--env","REDISCLI_AUTH=redis-test-only",id,"redis-cli","--raw",verb]);
  if(verb==="FLUSHDB"?out!=="OK":!/^\d+$/.test(out)) throw Error("Unexpected isolated Redis acknowledgement");
  process.stdout.write(out+"\n");
}
async function verifyRetired(ownerId) {
  const file=receipt(ownerId), rows=fs.readFileSync(file,"utf8").trim().split(/\r?\n/);
  const header=rows.shift().split("\t");
  if(header.length!==4 || header[0]!=="owner" || header[1]!==ownerId || header[2]!==EXPECTED_NODE) throw Error("Unbound fixture receipt");
  fixtureDatabase(header[3]);
  const entries = rows.map(row => {
    const [kind,id,...extra]=row.split("\t");
    if(extra.length || !["reaper","container","network"].includes(kind) || !ID.test(id)) throw Error("Malformed fixture receipt");
    return {kind,id};
  });
  const ids=entries.map(e=>e.id);
  if(new Set(ids).size!==ids.length) throw Error("Duplicate resource identity in receipt");
  const deadline=Date.now()+55_000;
  do {
    const stillOwned=await docker(["ps","-a","--no-trunc","-q","--filter","label=campuseats.fixture-owner="+ownerId]);
    const live=await Promise.all(entries.map(({kind,id})=>kind==="network"
      ?docker(["network","ls","--no-trunc","-q","--filter","id="+id])
      :docker(["ps","-a","--no-trunc","-q","--filter","id="+id])));
    if(header[3]==="redis_failure_test") {
      const stillNamed=await docker(["network","ls","-q","--filter","name=^campuseats-"+ownerId+"$"]);
      if(stillNamed) live.push(stillNamed);
    }
    if(!stillOwned && live.every(x=>!x)){process.stdout.write("RETIRED\t"+ownerId+"\t"+ids.length+"\n");return;}
    await delay(1000);
  }while(Date.now()<deadline);
  throw Error("Fixture/reaper still present after exit");
}

// Use the SDK's documented protected before-create hook: an ephemeral port is
// reachable from the local JUnit process, not from other hosts on the LAN.
const localOnly = Base => class LocalFixture extends Base {
  async containerCreated(id) {
    if (super.containerCreated) await super.containerCreated(id);
    if (!ID.test(id)) throw Error("Invalid fixture container");
    const stamp=await docker(["container","inspect","--format", '{{.Id}} {{index .Config.Labels "campuseats.fixture-owner"}}',id]);
    if(stamp!==id+" "+owner) throw Error("SDK and CLI fixture identities differ");
    if(this.campusExpectedConfig && await docker(["container","inspect","--format","{{.Image}}",id])!==this.campusExpectedConfig) throw Error("Hosted maintained fixture differs from its verified image");
    const binds=JSON.parse(await docker(["container","inspect","--format","{{json .HostConfig.PortBindings}}", id]));
    if(!binds || !Object.keys(binds).length || Object.values(binds).some(entries=>!entries.length || entries.some(e=>e.HostIp!=="127.0.0.1"))) throw Error("Docker did not bind this fixture exclusively on loopback");
    logOwned("container",id);
    if(this.campusObserveOwnedMysql && this.campusExpectedConfig)this.campusObservedMysqlId=id;
  }
  async beforeContainerCreated() {
    if (super.beforeContainerCreated) await super.beforeContainerCreated();
    const bindings = this.hostConfig.PortBindings;
    if (!bindings || !Object.keys(bindings).length) throw Error("Fixture declared no ports");
    for (const entries of Object.values(bindings)) for (const entry of entries) {
      if (entry.HostPort !== "0") throw Error("A fixture cannot reserve a fixed host port");
      entry.HostIp = "127.0.0.1";
    }
  }
};
const LocalMySqlContainer = localOnly(MySqlContainer);
const LocalGenericContainer = localOnly(GenericContainer);
async function stopAll() {
  ending = true;
  if (!stopping) stopping = (async () => {
    const failures = [];
    for (const c of [...owned].reverse()) {
      try {
        if(process.env.CAMPUSEATS_FIXTURE_DATABASE==="campus_test" && owned.length===2 && c===owned[1]){
          const id=c.getId();
          const state=await docker(["container","inspect","--format",'{{.Id}} {{index .Config.Labels "campuseats.fixture-owner"}} {{.State.Paused}}',id]);
          if(state===id+" "+owner+" true") await setCommerceRedisPaused(owner,id,"unpause");
          else if(state!==id+" "+owner+" false") throw Error("Cannot validate this Commerce Redis before shutdown");
        }
      } catch(e) { failures.push(e); }
      try { await c.stop({ timeout: 10_000, remove: true, removeVolumes: true }); }
      catch (e) { failures.push(e); }
    }
    if(ownedNetwork){try {await ownedNetwork.stop();} catch(e){failures.push(e);}}
    if (failures.length) throw new AggregateError(failures, "Failed to release owned test fixtures");
  })();
  return stopping;
}
async function startOwned(builder, ref, waitMs=timeout, service=undefined) {
  if (ending) throw Error("Maven parent ended before fixture startup");
  const c = await builder.withLabels(service ? {...labels,"campuseats.fixture-service":service} : labels).withStartupTimeout(waitMs).start();
  if (ending) {
    await c.stop({ timeout: 10_000, remove: true, removeVolumes: true });
    throw Error("Maven parent ended before fixture startup finished");
  }
  owned.push(c);
  const id = c.getId();
  if (!/^[a-f0-9]{64}$/.test(id)) throw Error("Unexpected fixture identity");
  // Same machine-readable format as the original hosted fixture identity collector.
  process.stderr.write(`Container ${ref} is starting: ${id}\n`);
  return c;
}
async function main({ unhealthyRedis=false }={}) {
  requireRuntime(process.versions.node);
  if ((process.env.TESTCONTAINERS_RYUK_DISABLED || "").toLowerCase() === "true") throw Error("Resource reaper must remain enabled");
  if (process.env.RYUK_CONTAINER_IMAGE && process.env.RYUK_CONTAINER_IMAGE !== "testcontainers/ryuk:0.14.0") throw Error("Unexpected helper reference");
  const db=fixtureDatabase(process.env.CAMPUSEATS_FIXTURE_DATABASE ?? "cluster_test");
  const topology=process.env.CAMPUSEATS_FIXTURE_TOPOLOGY ?? "mysql-redis";
  const profile=fixtureProfile(db,topology);
  if(unhealthyRedis && !profile.redis) throw Error("No Redis in this fixture");
  const record=receipt(owner);
  fs.mkdirSync(receiptDir,{recursive:true});
  fs.writeFileSync(record,["owner",owner,EXPECTED_NODE,db].join("\t")+"\n",{flag:"wx",mode:0o600});
  let finish;
  const close = new Promise(resolve => { finish = resolve; });
  const requestClose = () => { ending = true; finish(); };
  process.stdin.once("end", requestClose);
  process.stdin.once("close", requestClose);
  process.stdin.once("error", requestClose);
  process.once("SIGTERM", requestClose);
  process.once("SIGINT", requestClose);
  process.stdin.resume();
  try {
    const client = await getContainerRuntimeClient();
    if (!["127.0.0.1", "localhost", "::1"].includes(client.info.containerRuntime.host)) throw Error("Only local Docker is allowed for this fixture");
    const active = await client.container.list();
    if (active.some(c => c.State === "running" && c.Labels?.["org.testcontainers.ryuk"] === "true" && c.Labels?.["org.testcontainers.lang"] === "node")) {
      throw Error("An existing Node reaper is active; refusing to join an unrelated fixture session");
    }
    const dbRefs=await fixtureDBBindings();
    const reaper = await getReaper(client);
    if (!/^[a-f0-9]{64}$/.test(reaper.containerId)) throw Error("No real resource reaper");
    const reaperStamp=await docker(["container","inspect","--format",'{{.Id}} {{index .Config.Labels "org.testcontainers.ryuk"}}', reaper.containerId]);
    if(reaperStamp!==reaper.containerId+" true") throw Error("SDK and CLI helper identities differ");
    logOwned("reaper",reaper.containerId);
    process.stderr.write(`Container testcontainers/ryuk:0.14.0 is starting: ${reaper.containerId}\n`);
    // The Java Flyway suite requests root with no MYSQL_USER; the official MySQL entry point
    // rejects root as an ordinary MYSQL_USER. The two ordinary MySQL-only suites had no cap.
    let mysqlBuilder = profile.root
      ? new LocalGenericContainer(dbRefs.mysql.ref).withExposedPorts(3306).withEnvironment({MYSQL_DATABASE: db, MYSQL_ROOT_PASSWORD: "test"})
      : new LocalMySqlContainer(dbRefs.mysql.ref).withDatabase(db).withUsername("test").withUserPassword("test").withRootPassword("test");
    mysqlBuilder=bindMaintainedFixture(mysqlBuilder,dbRefs.mysql);
    if(profile.capped) mysqlBuilder=mysqlBuilder.withResourcesQuota({ memory: 0.75 });
    const mysqlProbe=profile.root
      ? 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysql --protocol=tcp -h127.0.0.1 -uroot "$MYSQL_DATABASE" --batch --skip-column-names -e "SELECT 1" | grep -qx 1'
      : 'MYSQL_PWD="$MYSQL_PASSWORD" mysql --protocol=tcp -h127.0.0.1 -u"$MYSQL_USER" "$MYSQL_DATABASE" --batch --skip-column-names -e "SELECT 1" | grep -qx 1';
    const mysql=await startOwned(mysqlBuilder.withHealthCheck({ test: ["CMD-SHELL",mysqlProbe],interval:1000,timeout:3000,retries:90 })
      .withWaitStrategy(mysqlFixtureHealthWait(mysqlBuilder,dbRefs.mysql)),dbRefs.mysql.ref);
    const redis = profile.redis ? await startOwned(bindMaintainedFixture(new LocalGenericContainer(dbRefs.redis.ref),dbRefs.redis).withExposedPorts(6379)
      .withHealthCheck({test:["CMD-SHELL",unhealthyRedis ? "exit 1" : "redis-cli PING | grep -qx PONG"],interval:1000,timeout:3000,retries:unhealthyRedis?2:40})
      .withWaitStrategy(Wait.forHealthCheck()),dbRefs.redis.ref,unhealthyRedis?12_000:timeout) : null;
    const host=mysql.getHost(), port=mysql.getMappedPort(3306), rh=redis?.getHost(), rp=redis?.getMappedPort(6379);
    const loopback=h=>["127.0.0.1","localhost","::1"].includes(h);
    const assigned=n=>Number.isInteger(n)&&n>0&&n<=65535;
    if(!loopback(host)||!assigned(port)||(redis&&(!loopback(rh)||!assigned(rp)))) throw Error("Expected isolated loopback and assigned ports");
    const fields=["READY",host,port,rh??"-",rp??"-",mysql.getId(),redis?.getId()??"-",owner,db,topology];
    if(topology === "redis-fault-network") {
      ownedNetwork=await new Network({nextUuid:()=>"campuseats-"+owner}).start();
      const nid=ownedNetwork.getId();
      if(!ID.test(nid)) throw Error("No isolated network identity");
      logOwned("network",nid);
      const [n]=JSON.parse(await docker(["network","inspect",nid]));
      if(n.Id!==nid || n.Name!=="campuseats-"+owner || n.Labels?.["org.testcontainers.session-id"]!==reaper.sessionId) throw Error("Network not bound to this test and reaper");
      const startChannel=alias=>startOwned(bindMaintainedFixture(new LocalGenericContainer(dbRefs.redis.ref),dbRefs.redis).withNetwork(ownedNetwork)
        .withNetworkAliases(alias).withExposedPorts(6379).withCommand(["redis-server","--requirepass","redis-test-only"])
        .withHealthCheck({test:["CMD-SHELL","REDISCLI_AUTH=redis-test-only redis-cli PING | grep -qx PONG"],interval:1000,timeout:3000,retries:40})
        .withWaitStrategy(Wait.forHealthCheck()),dbRefs.redis.ref,timeout,alias);
      const control=await startChannel("control"), cache=await startChannel("cache");
      // This is a private, freshly built local test image, never pulled as a registry substitute.
      const proxyID=await docker(["image","inspect","--format","{{.Id}}",proxyRef]);
      if(!/^sha256:[a-f0-9]{64}$/.test(proxyID) || proxyID!==process.env.CAMPUSEATS_FIXTURE_PROXY_CONFIG) throw Error("Expected the verified local test proxy build");
      const proxy=await startOwned(new LocalGenericContainer(proxyRef).withNetwork(ownedNetwork).withExposedPorts(8474,8666,8667)
        .withWaitStrategy(Wait.forHttp("/version",8474).forStatusCode(200)),proxyRef,timeout,"proxy");
      if(await docker(["container","inspect","--format","{{.Image}}",proxy.getId()])!==proxyID) throw Error("Actual fault helper differs from its verified config");
      const ph=proxy.getHost(), pp=[8474,8666,8667].map(n=>proxy.getMappedPort(n));
      if(!loopback(ph)||!pp.every(assigned)||new Set(pp).size!==3) throw Error("Unusable local proxy ports");
      fields.push(ph,...pp,control.getId(),cache.getId(),proxy.getId());
    }
    process.stdout.write(fields.join("\t")+"\n");
    await close;
  } finally { try { await stopAll(); } finally { process.stdin.pause(); process.stdin.destroy(); } }
}
module.exports = { localOnly, requireRuntime, receipt, fixtureDatabase, fixtureProfile, commerceRedisIdentity, linkedRedisIdentity, projectOwnedMysqlHealth, observeFailedHealthWait };
if (require.main === module) {
  const args=process.argv.slice(2);
  const action=async () => {
    requireRuntime(process.versions.node);
    if(args.length===5 && args[0]==="--linked-redis") return linkedRedisCommand(args[1],args[2],args[3],args[4]);
    if(args.length===4 && args[0]==="--commerce-redis") return setCommerceRedisPaused(args[1],args[2],args[3]);
    if(args.length===2 && args[0]==="--verify-retired") return verifyRetired(args[1]);
    if(args.length===1 && args[0]==="--self-test-unhealthy-redis") return main({unhealthyRedis:true});
    if(args.length) throw Error("Unexpected fixture arguments");
    return main();
  };
  action().catch(error => { process.stderr.write(String(error?.message || "Fixture startup failed")+"\n");process.exitCode=1; });
}
