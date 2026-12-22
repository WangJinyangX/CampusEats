package com.campuseats.platform;

import com.campuseats.infra.Db;
import java.util.*;
import org.springframework.stereotype.Service;

/** Scope-aware read models of refund and notification history, separate from task ownership. */
@Service
public class JobHistoryQueryService {
  private final Db db;
  private final PlatformScope scope;

  public JobHistoryQueryService(Db db, PlatformScope scope) {
    this.db = db;
    this.scope = scope;
  }

  public List<Map<String, Object>> refunds(Long store) {
    return refunds(store, HistoryQuery.EMPTY);
  }

  public List<Map<String, Object>> refunds(Long store, HistoryQuery query) {
    if (store == null) scope.platform();
    else scope.merchant(store, false);
    int pageLimit = query.validate(Set.of("REQUESTED", "PROCESSING", "FAILED", "SUCCEEDED"), true);
    var args = new ArrayList<Object>();
    String filter = "";
    if (store != null) {
      filter = " AND r.store_id=?";
      args.add(store);
    }
    filter += query.conditions("r", args);
    if (query.orderNumber() != null) {
      filter += " AND EXISTS (SELECT 1 FROM orders o WHERE o.id=r.order_id AND o.number=?)";
      args.add(query.orderNumber());
    }
    args.add(pageLimit);
    var rows =
        db.rows(
            "SELECT r.* FROM refund_request r WHERE 1=1" + filter + " ORDER BY r.id DESC LIMIT ?",
            args.toArray());
    rows.forEach(r -> r.remove("lease_token"));
    return rows;
  }

  public List<Map<String, Object>> events(Long store) {
    return events(store, HistoryQuery.EMPTY);
  }

  public List<Map<String, Object>> events(Long store, HistoryQuery query) {
    if (store == null) scope.platform();
    else scope.merchant(store, true);
    int pageLimit = query.validate(Set.of("REQUESTED", "PROCESSING", "FAILED", "SUCCEEDED"), true);
    var args = new ArrayList<Object>();
    String filter = "";
    if (store != null) {
      filter = " AND e.store_id=?";
      args.add(store);
    }
    filter += query.conditions("e", args);
    if (query.orderNumber() != null) {
      filter +=
          " AND e.event_type<>'CACHE_INVALIDATE' AND EXISTS"
              + " (SELECT 1 FROM orders o WHERE o.id=e.aggregate_id AND o.number=?)";
      args.add(query.orderNumber());
    }
    args.add(pageLimit);
    return db.rows(
        "SELECT e.id,e.event_type,e.aggregate_id,e.state,e.attempts,e.last_error,"
            + "e.next_attempt_at,e.store_id,e.created_at FROM outbox_event e WHERE 1=1"
            + filter
            + " ORDER BY e.id DESC LIMIT ?",
        args.toArray());
  }
}
