package com.campuseats.infra;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.connection.RedisConnection;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.connection.RedisServerCommands;
import org.springframework.data.redis.core.StringRedisTemplate;

class OperationalMetricsTest {
  private static void stubOutbox(Db db) {
    when(db.one(contains("AS DATETIME(6)"), any(Object[].class))).thenReturn(java.util.Map.of(
        "oldest", 7L, "backlog", 4L, "ready", 1L, "backoff", 1L, "processing", 0L,
        "lease_expired", 0L, "failed", 2L, "unclassified", 0L));
  }
  @Test
  void reportsEvictedKeysWithoutChangingDatabaseMetricValidity() {
    var redis = mock(StringRedisTemplate.class);
    var factory = mock(RedisConnectionFactory.class);
    var connection = mock(RedisConnection.class);
    var server = mock(RedisServerCommands.class);
    when(redis.getConnectionFactory()).thenReturn(factory);
    when(factory.getConnection()).thenReturn(connection);
    when(connection.serverCommands()).thenReturn(server);
    var info = new java.util.Properties();
    info.setProperty("evicted_keys", "17");
    when(server.info("stats")).thenReturn(info);
    var registry = new SimpleMeterRegistry();
    var db = mock(Db.class);
    when(db.one(contains("TIMESTAMPDIFF"), any(Object[].class)))
        .thenReturn(java.util.Map.of("age", 5L));
    stubOutbox(db);
    var metrics =
        new OperationalMetrics(
            db, redis, registry, new RuntimeOperations(java.time.Clock.systemUTC(), true), java.time.Clock.systemUTC(), ".local/uploads");
    metrics.sample();
    assertEquals(17, registry.get("campus.redis.evicted.keys").gauge().value());
    assertEquals(1, registry.get("campus.metrics.valid").gauge().value());
    assertEquals(5, registry.get("campus.refund.oldest.wait.seconds").gauge().value());
    when(server.info("stats")).thenThrow(new IllegalStateException("stats denied"));
    metrics.sample();
    assertEquals(-1, registry.get("campus.redis.evicted.keys").gauge().value());
    assertEquals(0, registry.get("campus.redis.degraded").gauge().value());
  }

  @Test
  void databaseFailureInvalidatesOldSamplesAndRecoveryRestoresValidity() {
    var db = mock(Db.class);
    var registry = new SimpleMeterRegistry();
    when(db.count(anyString())).thenReturn(4L);
    when(db.one(contains("TIMESTAMPDIFF"), any(Object[].class)))
        .thenReturn(java.util.Map.of("age", 5L));
    stubOutbox(db);
    var metrics =
        new OperationalMetrics(
            db,
            mock(StringRedisTemplate.class),
            registry,
            new RuntimeOperations(java.time.Clock.systemUTC(), true), java.time.Clock.systemUTC(), ".local/uploads");
    metrics.sample();
    assertEquals(1, registry.get("campus.metrics.valid").gauge().value());
    assertEquals(7, registry.get("campus.outbox.oldest.wait.seconds").gauge().value());
    assertEquals(2, registry.get("campus.outbox.events").tag("phase", "failed").gauge().value());
    when(db.count(anyString())).thenThrow(new IllegalStateException());
    metrics.sample();
    assertEquals(0, registry.get("campus.metrics.valid").gauge().value());
    assertEquals(-1, registry.get("campus.refund.failed").gauge().value());
    assertEquals(-1, registry.get("campus.outbox.oldest.wait.seconds").gauge().value());
    for (String phase : OutboxQueueMetrics.PHASES)
      assertEquals(-1, registry.get("campus.outbox.events").tag("phase", phase).gauge().value());
    assertEquals(1, registry.get("campus.metrics.failures").counter().count());
    doReturn(0L).when(db).count(anyString());
    metrics.sample();
    assertEquals(1, registry.get("campus.metrics.valid").gauge().value());
    assertEquals(0, registry.get("campus.refund.failed").gauge().value());
    assertEquals(7, registry.get("campus.outbox.oldest.wait.seconds").gauge().value());
  }
}
