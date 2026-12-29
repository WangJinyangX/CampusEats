"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { localOnly } = require("./cluster-worker.cjs");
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
