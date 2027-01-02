package com.campuseats.infra;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.concurrent.*;
import java.util.regex.Pattern;
import org.junit.jupiter.api.extension.*;

/** Reversible trial. The original test methods run unchanged against real loopback services. */
public final class NodeClusterFixture implements BeforeAllCallback, AfterAllCallback {
  private final String databaseName;
  private final String topology;

  public NodeClusterFixture() { this("cluster_test"); }

  public NodeClusterFixture(String databaseName) { this(databaseName, "mysql-redis"); }
  public static NodeClusterFixture mysqlOnly(String databaseName, boolean root) {
    return new NodeClusterFixture(databaseName, root ? "mysql-root" : "mysql");
  }
  public static NodeClusterFixture redisFaultNetwork() {
    return new NodeClusterFixture("redis_failure_test", "redis-fault-network");
  }
  private NodeClusterFixture(String databaseName, String topology) {
    if (!databaseName.matches("[a-z][a-z0-9_]{0,47}")) {
      throw new IllegalArgumentException("Invalid synthetic fixture database name");
    }
    this.databaseName = databaseName;
    this.topology = topology;
  }

  private Process worker;
  private Path script;
  private Path executable;

  static Path runtime(String configured) throws IOException {
    if (configured == null || configured.isBlank()) {
      throw new IOException("CAMPUSEATS_FIXTURE_NODE must name the verified absolute Node executable");
    }
    Path candidate = Path.of(configured);
    if (!candidate.isAbsolute()) {
      throw new IOException("A relative fixture executable is not accepted");
    }
    Path actual = candidate.toRealPath();
    String basename = actual.getFileName().toString();
    if (!(basename.equals("node") || basename.equalsIgnoreCase("node.exe"))
        || !Files.isRegularFile(actual) || !Files.isExecutable(actual)) {
      throw new IOException("Invalid Node executable");
    }
    return actual;
  }

  private static Thread relay(InputStream stream) {
    return Thread.ofVirtual().start(() -> {
      try (var reader=new BufferedReader(new InputStreamReader(stream,StandardCharsets.UTF_8))) {
        for(String line; (line=reader.readLine())!=null;) System.out.println("[isolated-fixture] "+line);
      } catch(IOException ex) { System.err.println("Could not finish isolated fixture diagnostics"); }
    });
  }
  private final String owner = java.util.UUID.randomUUID().toString();
  private volatile String[] row;
  public final Endpoint mysql = new Endpoint(true);
  public final Endpoint redis = new Endpoint(false);
  private static final Pattern ID = Pattern.compile("[0-9a-f]{64}");

  @Override public void beforeAll(ExtensionContext context) throws Exception {
    Path module = Path.of(System.getProperty("user.dir")).toRealPath();
    Path repo = module.getFileName().toString().equals("campuseats-server") ? module.getParent() : module;
    if (!Files.isRegularFile(repo.resolve("campuseats-server/pom.xml"))) throw new IOException("Unknown reactor root");
    script = repo.resolve("scripts/test-fixtures/cluster-worker.cjs");
    if (!Files.isRegularFile(script)) throw new IOException("Missing checked-in Node fixture entry point");
    executable = runtime(System.getenv("CAMPUSEATS_FIXTURE_NODE"));
    var process = new ProcessBuilder(executable.toString(), script.toString()).directory(script.getParent().toFile());
    process.environment().put("CAMPUSEATS_FIXTURE_OWNER",owner);
    process.environment().put("CAMPUSEATS_FIXTURE_DATABASE", databaseName);
    process.environment().put("CAMPUSEATS_FIXTURE_TOPOLOGY", topology);
    worker = process.start();
    relay(worker.getErrorStream());
    try {
      var reader = new BufferedReader(new InputStreamReader(worker.getInputStream(), StandardCharsets.UTF_8));
      String line = CompletableFuture.supplyAsync(() -> {
        try { return reader.readLine(); } catch (IOException e) { throw new UncheckedIOException(e); }
      }).get(260, TimeUnit.SECONDS);
      if (line == null || line.length() > 512) throw new IOException("Fixture ended without readiness receipt");
      var cells = line.split("\\t", -1);
      boolean fault = "redis-fault-network".equals(topology);
      if (cells.length != (fault ? 17 : 10) || !cells[0].equals("READY") || !topology.equals(cells[9])
          || !ID.matcher(cells[5]).matches()) throw new IOException("Invalid fixture receipt");
      boolean dual = "mysql-redis".equals(topology);
      if (dual ? (!ID.matcher(cells[6]).matches() || cells[5].equals(cells[6]))
               : !(cells[3].equals("-") && cells[4].equals("-") && cells[6].equals("-"))) {
        throw new IOException("Fixture did not provide its original topology");
      }
      for (int n : dual ? new int[]{1, 3} : new int[]{1}) {
        if (!java.util.Set.of("127.0.0.1", "localhost", "::1").contains(cells[n])) throw new IOException("Not a loopback fixture");
        int port=Integer.parseInt(cells[n+1]); if(port<1 || port>65535) throw new IOException("Invalid fixture port");
      }
      if (fault) {
        if (!java.util.Set.of("127.0.0.1", "localhost", "::1").contains(cells[10])) throw new IOException("Proxy is not loopback");
        var ports = new java.util.HashSet<Integer>();
        for (int n : new int[]{11,12,13}) {
          int value = Integer.parseInt(cells[n]);
          if (value < 1 || value > 65535 || !ports.add(value)) throw new IOException("Invalid isolated proxy port");
        }
        var ids = new java.util.HashSet<String>();
        for (int n : new int[]{5,14,15,16}) {
          if (!ID.matcher(cells[n]).matches() || !ids.add(cells[n])) throw new IOException("Invalid isolated fault-test container");
        }
      }
      if(!owner.equals(cells[7]) || !databaseName.equals(cells[8])) throw new IOException("Worker owner or database does not match this fixture");
      row=cells;
    } catch (Exception error) {
      try { closeWorker(); } catch(Exception cleanup) { error.addSuppressed(cleanup); }
      throw error;
    }
  }
  @Override public void afterAll(ExtensionContext context) throws Exception { closeWorker(); }
  private void closeWorker() throws Exception {
    row=null; Process p=worker; worker=null; if(p==null) return;
    Exception failure=null;
    try { p.getOutputStream().close(); } catch (IOException e) { failure=e; }
    if(!p.waitFor(35,TimeUnit.SECONDS)) {
      p.destroy();
      if(!p.waitFor(8,TimeUnit.SECONDS)) {
        p.destroyForcibly();
        if(!p.waitFor(8,TimeUnit.SECONDS)) throw new IOException("Fixture worker could not be reaped");
      }
      failure=new IOException("Fixture worker did not shut down gracefully");
    }
    if(p.exitValue()!=0 && failure==null) failure=new IOException("Fixture worker exited with status "+p.exitValue());
    // A clean process exit alone cannot establish removal of an unhealthy or partially started container.
    var retirement=new ProcessBuilder(executable.toString(),script.toString(),"--verify-retired",owner)
        .directory(script.getParent().toFile()).redirectErrorStream(true).start();
    var retirementOutput=relay(retirement.getInputStream());
    if(!retirement.waitFor(75,TimeUnit.SECONDS)) {
      retirement.destroyForcibly();retirement.waitFor(8,TimeUnit.SECONDS);
      throw new IOException("Fixture retirement audit timed out",failure);
    }
    retirementOutput.join(2000);
    if(retirement.exitValue()!=0) throw new IOException("Owned fixture resources did not retire",failure);
    if(failure!=null) throw failure;
  }
  private String[] faultReady() {
    if (row == null || !"redis-fault-network".equals(topology)) throw new IllegalStateException("Isolated fault stack not ready");
    return row;
  }
  public final LinkedProxy proxy = new LinkedProxy();
  public final LinkedRedis control = new LinkedRedis("control",14);
  public final LinkedRedis cache = new LinkedRedis("cache",15);
  public final class LinkedProxy {
    public String getHost() { return faultReady()[10]; }
    public int getControlPort() { return getMappedPort(8474); }
    public int getMappedPort(int target) {
      int n = switch (target) {
        case 8474 -> 11; case 8666 -> 12; case 8667 -> 13;
        default -> throw new IllegalArgumentException("Unmapped isolated fault port");
      };
      return Integer.parseInt(faultReady()[n]);
    }
  }
  public record RedisResult(int getExitCode, String getStdout, String getStderr) {}
  public final class LinkedRedis {
    private final String alias; private final int column;
    private LinkedRedis(String name,int index) { alias=name; column=index; }
    public RedisResult command(String verb) throws Exception {
      if (!java.util.Set.of("DBSIZE","FLUSHDB").contains(verb)) throw new IllegalArgumentException("Unsupported fixture operation");
      String cid=faultReady()[column];
      var command = new ProcessBuilder(executable.toString(),script.toString(),"--linked-redis",owner,alias,cid,verb)
          .directory(script.getParent().toFile()).start();
      try {
        if (!command.waitFor(40,TimeUnit.SECONDS)) throw new IOException("Timed out reading isolated test Redis");
        String out = new String(command.getInputStream().readNBytes(256),StandardCharsets.UTF_8);
        String err = new String(command.getErrorStream().readNBytes(1024),StandardCharsets.UTF_8);
        return new RedisResult(command.exitValue(),out,err);
      } finally {
        if (command.isAlive()) { command.destroyForcibly(); command.waitFor(8,TimeUnit.SECONDS); }
      }
    }
  }
  public final class Endpoint {
    private final boolean database; Endpoint(boolean isDatabase){database=isDatabase;}
    private String[] ready() {
      if (row == null) throw new IllegalStateException("Fixture not ready");
      if (!database && !"mysql-redis".equals(topology)) throw new IllegalStateException("No Redis in this fixture");
      return row;
    }
    public String getHost(){return ready()[database?1:3];}
    public int getMappedPort(int internal){if(internal!=(database?3306:6379))throw new IllegalArgumentException("Unexpected fixture port");return Integer.parseInt(ready()[database?2:4]);}
    public String getJdbcUrl() {
      if (!database) {
        throw new IllegalStateException("Not MySQL");
      }
      String host = getHost();
      if (host.contains(":")) {
        host = "[" + host + "]";
      }
      return "jdbc:mysql://" + host + ":" + getMappedPort(3306)
          + "/" + databaseName + "?useSSL=false&allowPublicKeyRetrieval=true";
    }
    public void setPausedForCommerceTest(boolean pause) {
      if (database || !"campus_test".equals(databaseName)) {
        throw new IllegalStateException("Only Commerce's isolated Redis accepts this lifecycle operation");
      }
      String redisId = ready()[6];
      String action = pause ? "pause" : "unpause";
      try {
        var command = new ProcessBuilder(executable.toString(), script.toString(), "--commerce-redis", owner, redisId, action)
            .directory(script.getParent().toFile()).redirectErrorStream(true).start();
        Thread output = relay(command.getInputStream());
        if (!command.waitFor(55, TimeUnit.SECONDS)) {
          command.destroyForcibly();
          command.waitFor(8, TimeUnit.SECONDS);
          throw new IOException("Isolated Redis transition timed out");
        }
        output.join(2000);
        if (command.exitValue() != 0) throw new IOException("Isolated Redis transition did not complete");
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        throw new IllegalStateException("Interrupted during isolated Redis transition", e);
      } catch (IOException e) {
        throw new IllegalStateException("Failed to control Commerce's isolated Redis", e);
      }
    }
    public String getDatabaseName(){if(!database)throw new IllegalStateException("Not MySQL");return databaseName;}
    public String getUsername(){return "mysql-root".equals(topology) ? "root" : "test";} public String getPassword(){return "test";}
  }
}
