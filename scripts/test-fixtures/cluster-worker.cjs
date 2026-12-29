"use strict";
const { randomUUID } = require("node:crypto");

const { GenericContainer, Wait, getReaper, getContainerRuntimeClient } = require("testcontainers");
const { MySqlContainer } = require("@testcontainers/mysql");

const suite = "cluster-coordination";
const owner = randomUUID();
const owned = [];
let ending = false;
let stopping;
const labels = { "campuseats.test-suite": suite, "campuseats.fixture-owner": owner };
const timeout = 110_000;

// Use the SDK's documented protected before-create hook: an ephemeral port is
// reachable from the local JUnit process, not from other hosts on the LAN.
const localOnly = Base => class LocalFixture extends Base {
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
const LocalRedisContainer = localOnly(GenericContainer);
async function stopAll() {
  ending = true;
  if (!stopping) stopping = (async () => {
    const failures = [];
    for (const c of [...owned].reverse()) {
      try { await c.stop({ timeout: 10_000, remove: true, removeVolumes: true }); }
      catch (e) { failures.push(e); }
    }
    if (failures.length) throw new AggregateError(failures, "Failed to release owned test fixtures");
  })();
  return stopping;
}
async function startOwned(builder, ref) {
  if (ending) throw Error("Maven parent ended before fixture startup");
  const c = await builder.withLabels(labels).withStartupTimeout(timeout).start();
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
async function main() {
  if ((process.env.TESTCONTAINERS_RYUK_DISABLED || "").toLowerCase() === "true") throw Error("Resource reaper must remain enabled");
  if (process.env.RYUK_CONTAINER_IMAGE && process.env.RYUK_CONTAINER_IMAGE !== "testcontainers/ryuk:0.14.0") throw Error("Unexpected helper reference");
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
    const reaper = await getReaper(client);
    if (!/^[a-f0-9]{64}$/.test(reaper.containerId)) throw Error("No real resource reaper");
    process.stderr.write(`Container testcontainers/ryuk:0.14.0 is starting: ${reaper.containerId}\n`);
    const mysql = await startOwned(new LocalMySqlContainer("mysql:8.4")
      .withDatabase("cluster_test").withUsername("test").withUserPassword("test")
      .withRootPassword("test").withResourcesQuota({ memory: 0.75 })
      .withHealthCheck({ test: ["CMD-SHELL", 'MYSQL_PWD="$MYSQL_PASSWORD" mysql --protocol=tcp -h127.0.0.1 -u"$MYSQL_USER" "$MYSQL_DATABASE" --batch --skip-column-names -e "SELECT 1" | grep -qx 1'], interval: 1000, timeout: 3000, retries: 90 })
      .withWaitStrategy(Wait.forHealthCheck()),"mysql:8.4");
    const redis = await startOwned(new LocalRedisContainer("redis:7.4-alpine").withExposedPorts(6379)
      .withHealthCheck({test:["CMD-SHELL","redis-cli PING | grep -qx PONG"],interval:1000,timeout:3000,retries:40})
      .withWaitStrategy(Wait.forHealthCheck()),"redis:7.4-alpine");
    const hosts = [mysql.getHost(),redis.getHost()];
    const ports = [mysql.getPort(), redis.getMappedPort(6379)];
    if (!hosts.every(h => /^(?:127\.0\.0\.1|localhost|::1)$/.test(h)) || !ports.every(n=>Number.isInteger(n)&&n>0&&n<=65535)) throw Error("Expected isolated loopback and assigned ports");
    process.stdout.write(["READY",hosts[0],ports[0],hosts[1],ports[1],mysql.getId(),redis.getId(),owner].join("\t")+"\n");
    await close;
  } finally { try { await stopAll(); } finally { process.stdin.pause(); process.stdin.destroy(); } }
}
module.exports = { localOnly };
if (require.main === module) main().catch(error => { process.stderr.write(String(error?.message || "Fixture startup failed")+"\n");process.exitCode=1; });
