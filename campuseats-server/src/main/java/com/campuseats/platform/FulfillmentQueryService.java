package com.campuseats.platform;

import static com.campuseats.common.BusinessException.require;

import com.campuseats.infra.Db;
import com.campuseats.security.Actor;
import java.time.*;
import java.util.*;
import org.springframework.stereotype.Service;

/** Role-scoped order and delivery projections; commands retain locks and mutations. */
@Service
public class FulfillmentQueryService {
  private final Db db;
  private final PlatformScope scope;
  private final Clock clock;

  public FulfillmentQueryService(Db db, PlatformScope scope, Clock clock) {
    this.db = db;
    this.scope = scope;
    this.clock = clock;
  }

  public List<Map<String, Object>> orders(Long store) {
    return orders(store, null);
  }

  public List<Map<String, Object>> orders(Long store, Long beforeId) {
    return orders(store, beforeId, null);
  }

  public List<Map<String, Object>> orders(Long store, Long beforeId, Integer limit) {
    int pageLimit = ListLimit.resolve(limit);
    require(beforeId == null || beforeId > 0, 400, "INVALID_CURSOR", "分页游标须为正整数");
    Actor a = Actor.current();
    String where;
    var args = new ArrayList<Object>();
    if (a.type().equals("USER")) {
      where = "o.user_id=?";
      args.add(a.id());
    } else if (a.role().equals("DELIVERER")) {
      require(a.campusId() != null, 403, "FORBIDDEN", "无配送校区");
      where = "o.courier_id=? AND o.campus_id=?";
      args.add(a.id());
      args.add(a.campusId());
    } else {
      require(store != null, 400, "STORE_REQUIRED", "请选择店铺");
      scope.merchant(store, false);
      where = "o.store_id=?";
      args.add(store);
    }
    if (beforeId != null) {
      where += " AND o.id<?";
      args.add(beforeId);
    }
    args.add(pageLimit);
    // Bound the order page before metadata joins; join reordering can otherwise scan all history.
    var rows =
        db.rows(
            "SELECT o.*,s.name store_name,c.name campus_name FROM (SELECT o.* FROM orders o WHERE "
                + where
                + " ORDER BY o.id DESC LIMIT ?) o JOIN store s ON s.id=o.store_id JOIN campus c ON"
                + " c.id=o.campus_id ORDER BY o.id DESC",
            args.toArray());
    decorateAll(rows, a);
    return rows;
  }

  public Map<String, Object> detail(long id) {
    var row = scope.order(id, false);
    var store = scope.store(Db.id(row, "store_id"), false);
    row.put("store_name", store.get("name"));
    var actor = Actor.current();
    decorateAll(List.of(row), actor);
    if (actor.type().equals("USER")) {
      row.put("campus_name", store.get("campus_name"));
      var items = db.rows(
          "SELECT i.request_id,d.name,i.quantity FROM aftersale_item i"
              + " JOIN order_detail d ON d.id=i.detail_id WHERE d.order_id=? ORDER BY d.id",
          id);
      @SuppressWarnings("unchecked")
      var refunds = (List<Map<String, Object>>) row.get("refunds");
      for (var refund : refunds) {
        var requestId = refund.get("aftersale_id");
        refund.put("items", requestId == null
            ? ((List<?>) row.get("details")).stream().map(detail -> {
                var fields = (Map<?, ?>) detail;
                return Map.of("name", fields.get("name"), "quantity", fields.get("number"));
              }).toList()
            : items.stream().filter(item -> requestId.equals(item.get("request_id")))
                .map(item -> Map.of("name", item.get("name"), "quantity", item.get("quantity")))
                .toList());
      }
    }
    return row;
  }

  private void decorateAll(List<Map<String, Object>> rows, Actor a) {
    if (rows.isEmpty()) return;
    var ids = rows.stream().map(r -> Db.id(r, "id")).toList();
    var details = grouped("order_detail", ids);
    var deliveries = grouped("delivery_task", ids);
    var aftersales = grouped("aftersale", ids);
    var refunds = grouped("refund_request", ids);
    var reviews = grouped("review", ids);
    boolean student = a.type().equals("USER");
    var stages = student
        ? db.named.queryForList(
            "SELECT order_id,stage,deadline_at FROM order_stage WHERE order_id IN (:ids)",
            Map.of("ids", ids)).stream()
            .collect(java.util.stream.Collectors.toMap(r -> Db.id(r, "order_id"), r -> r))
        : Map.<Long, Map<String, Object>>of();
    var at = LocalDateTime.now(clock);
    for (var row : rows) {
      long id = Db.id(row, "id");
      row.remove("pickup_hash");
      row.remove("request_hash");
      if (student) {
        var stage = stages.get(id);
        if (stage != null) {
          var deadline = stage.get("deadline_at") == null ? null : Db.time(stage.get("deadline_at"));
          row.put("stage", stage.get("stage"));
          row.put("stage_deadline_at", deadline);
          row.put("stage_overdue", deadline != null && !at.isBefore(deadline));
        }
      } else {
        row.remove("pickup_code");
        row.remove("pickup_point");
      }
      row.put("details", details.getOrDefault(id, List.of()));
      var own = deliveries.getOrDefault(id, List.of());
      row.put("delivery", own.isEmpty() ? null : own.getFirst());
      row.put("aftersales", aftersales.getOrDefault(id, List.of()));
      row.put("refunds", refunds.getOrDefault(id, List.of()));
      row.put("reviewed", reviews.containsKey(id));
      if (a.role().equals("DELIVERER")) {
        row.keySet()
            .retainAll(
                Set.of(
                    "id",
                    "number",
                    "status",
                    "version",
                    "store_id",
                    "campus_id",
                    "store_name",
                    "campus_name",
                    "fulfillment",
                    "ready",
                    "order_time",
                    "building_name",
                    "phone",
                    "address",
                    "room",
                    "consignee",
                    "delivery_started_at",
                    "delivery_time",
                    "completed_at",
                    "delivery_overdue",
                    "courier_id",
                    "delivery",
                    "details"));
        if (Db.integer(row, "status") >= 5)
          for (String field : List.of("phone", "address", "room", "consignee")) row.remove(field);
        @SuppressWarnings("unchecked")
        var safeDetails = (List<Map<String, Object>>) row.get("details");
        safeDetails.forEach(
            d -> d.keySet().retainAll(Set.of("id", "name", "number", "image", "dish_flavor")));
      }
    }
  }

  private Map<Long, List<Map<String, Object>>> grouped(String table, List<Long> ids) {
    var rows =
        db.named.queryForList(
            "SELECT * FROM " + table + " WHERE order_id IN (:ids) ORDER BY id", Map.of("ids", ids));
    var result = new HashMap<Long, List<Map<String, Object>>>();
    for (var row : rows) {
      row.remove("lease_token");
      result.computeIfAbsent(Db.id(row, "order_id"), ignored -> new ArrayList<>()).add(row);
    }
    return result;
  }

  public List<Map<String, Object>> pool() {
    Actor a = Actor.employee();
    require(a.campusId() != null, 403, "FORBIDDEN", "无配送校区");
    scope.courier(a.campusId());
    return db.rows(
        "SELECT t.id,t.order_id,t.version,s.name store_name,o.building_name,o.ready FROM"
            + " delivery_task t JOIN orders o ON o.id=t.order_id JOIN store s ON s.id=o.store_id"
            + " WHERE t.campus_id=? AND t.state='OPEN' AND o.status=3 AND NOT EXISTS (SELECT 1"
            + " FROM aftersale a WHERE a.order_id=o.id AND a.kind='CANCEL' AND a.state"
            + " IN('PENDING','ESCALATED')) ORDER BY t.id LIMIT 100",
        a.campusId());
  }
}
