"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { localOnly, requireRuntime, receipt } = require("./cluster-worker.cjs");
test("keeps Docker-assigned ports while narrowing each published interface", async () => {
  class Host { constructor() { this.hostConfig = { PortBindings: { "3306/tcp": [{ HostPort: "0" }], "6379/tcp": [{ HostPort: "0" }] }}; }
    async beforeContainerCreated(){ this.parentCalled = true; } }
  const host = new (localOnly(Host))();
  await host.beforeContainerCreated();
  assert.equal(host.parentCalled, true);
  for (const rows of Object.values(host.hostConfig.PortBindings)) assert.deepEqual(rows,[{HostPort:"0",HostIp:"127.0.0.1"}]);
});
test("refuses fixed ports or missing Docker port targets", async () => {
  for (const ports of [undefined, {}, {"6379/tcp":[{HostPort:"6379"}]}]) {
    const host = new (localOnly(class { constructor(){this.hostConfig={PortBindings:ports};} }))();
    await assert.rejects(host.beforeContainerCreated());
  }
});
test("requires the actual pinned runtime before engine access", () => {
  requireRuntime("24.24.0"); for(const bad of ["24.19.0","25.0.0","",undefined]) assert.throws(()=>requireRuntime(bad));
});
test("owner receipts cannot address arbitrary directories or a non-v4 identity", () => {
  assert.match(receipt("a0a00a00-aaaa-4aaa-8aaa-000000000000"),/fixture-owners/);
  for(const bad of ["..", "C:/other/file", "a0a00a00-aaaa-1aaa-8aaa-000000000000"]) assert.throws(()=>receipt(bad));
});


test("only uses a bounded synthetic database identifier, never a URI or a filesystem path", () => {
  const {fixtureDatabase} = require("./cluster-worker.cjs");
  for (const value of ["cluster_test", "timeout_test", "a", "a".repeat(48)]) assert.equal(fixtureDatabase(value), value);
  for (const bad of [undefined, "", "1first", "wrong path", "a".repeat(49), "/tmp/other"]) assert.throws(()=>fixtureDatabase(bad));
});

test("preserves the original root-only, ordinary-MySQL-only, and dual container profiles", () => {
  const {fixtureProfile} = require("./cluster-worker.cjs");
  assert.deepEqual(fixtureProfile("test","mysql-root"),{root:true,capped:true,redis:false});
  for(const name of ["storage_test","refund_contract_test"]) assert.deepEqual(fixtureProfile(name,"mysql"),{root:false,capped:false,redis:false});
  assert.deepEqual(fixtureProfile("cluster_test","mysql-redis"),{root:false,capped:true,redis:true});
  for(const args of [["cluster_test","mysql-root"],["test","mysql-redis"],["storage_test","mysql-redis"]]) assert.throws(()=>fixtureProfile(...args));
});

test("scopes pause and resume to the Commerce Redis, not MySQL, reaper or another suite", () => {
  const {commerceRedisIdentity} = require("./cluster-worker.cjs");
  const owner="a0a00a00-aaaa-4aaa-8aaa-000000000000", reaper="a".repeat(64), mysql="b".repeat(64), redis="c".repeat(64);
  const rows=["owner\t"+owner+"\t24.24.0\tcampus_test","reaper\t"+reaper,"container\t"+mysql,"container\t"+redis];
  for (const verb of ["pause","unpause"]) commerceRedisIdentity(owner,redis,verb,rows);
  for (const id of [mysql,reaper,"d".repeat(64)]) assert.throws(()=>commerceRedisIdentity(owner,id,"pause",rows));
  assert.throws(()=>commerceRedisIdentity(owner,redis,"stop",rows));
  assert.throws(()=>commerceRedisIdentity(owner,redis,"pause",[rows[0].replace("campus_test","other_db"),...rows.slice(1)]));
});

test("a synthetic linked Redis command cannot address another owner, service, network or verb", () => {
  const { linkedRedisIdentity,fixtureProfile } = require("./cluster-worker.cjs");
  const owner="a0a00a00-aaaa-4aaa-8aaa-000000000000", ids=["a","b","c","d","e","f"].map(x=>x.repeat(64));
  const rows=["owner\t"+owner+"\t24.24.0\tredis_failure_test",...ids.map((x,i)=>[["reaper","container","network","container","container","container"][i],x].join("\t"))];
  linkedRedisIdentity(owner,"control",ids[3],"FLUSHDB",rows); linkedRedisIdentity(owner,"cache",ids[4],"DBSIZE",rows);
  for (const [name,id,verb] of [["control",ids[4],"DBSIZE"],["cache",ids[0],"FLUSHDB"],["cache",ids[2],"FLUSHDB"],["cache",ids[4],"FLUSHALL"]])
    assert.throws(()=>linkedRedisIdentity(owner,name,id,verb,rows));
  assert.deepEqual(fixtureProfile("redis_failure_test","redis-fault-network"),{root:false,capped:true,redis:false});
  assert.throws(()=>fixtureProfile("cluster_test","redis-fault-network"));
});
