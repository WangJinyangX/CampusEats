package com.campuseats.infra;

import io.micrometer.core.instrument.MeterRegistry;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

/** One snapshot of the shared table; each instance observes the same queue, not a shard. */
final class OutboxQueueMetrics {
  static final List<String> PHASES =
      List.of("ready", "backoff", "processing", "lease_expired", "failed", "unclassified");
  private static final String SQL =
      """
      SELECT COUNT(*) backlog,
             COALESCE(GREATEST(0, TIMESTAMPDIFF(SECOND, MIN(CASE WHEN state IN
                  ('REQUESTED','PROCESSING') THEN created_at END), CURRENT_TIMESTAMP)),0) oldest,
             COUNT(CASE WHEN state='REQUESTED' AND next_attempt_at<=p.t THEN 1 END) ready,
             COUNT(CASE WHEN state='REQUESTED' AND next_attempt_at>p.t THEN 1 END) backoff,
             COUNT(CASE WHEN state='PROCESSING' AND lease_until>=p.t THEN 1 END) processing,
             COUNT(CASE WHEN state='PROCESSING' AND lease_until<p.t THEN 1 END) lease_expired,
             COUNT(CASE WHEN state='FAILED' THEN 1 END) failed,
             COUNT(CASE WHEN state NOT IN ('REQUESTED','PROCESSING','FAILED') OR
                   (state='PROCESSING' AND lease_until IS NULL) THEN 1 END) unclassified
      FROM outbox_event CROSS JOIN (SELECT CAST(? AS DATETIME(6)) t) p
      WHERE state <> 'SUCCEEDED'
      """;

  private record Snapshot(long backlog, long oldest, Map<String, Long> phases) {}
  private volatile Snapshot snapshot;

  OutboxQueueMetrics(MeterRegistry registry) {
    io.micrometer.core.instrument.Gauge.builder("campus.outbox.backlog", this,
            q -> { var s = q.snapshot; return s == null ? -1 : s.backlog(); })
        .register(registry);
    io.micrometer.core.instrument.Gauge.builder("campus.outbox.oldest.wait.seconds", this,
            q -> { var s = q.snapshot; return s == null ? -1 : s.oldest(); })
        .register(registry);
    for (String phase : PHASES)
      io.micrometer.core.instrument.Gauge.builder("campus.outbox.events", this,
              q -> { var s = q.snapshot; return s == null ? -1 : s.phases().get(phase); })
          .tag("phase", phase)
          .register(registry);
  }

  void sample(Db db, LocalDateTime now) {
    var values = db.one(SQL, now);
    var phases = new java.util.HashMap<String, Long>();
    for (String phase : PHASES) phases.put(phase, Db.id(values, phase));
    snapshot = new Snapshot(Db.id(values, "backlog"), Db.id(values, "oldest"), Map.copyOf(phases));
  }

  void invalidate() { snapshot = null; }
}
