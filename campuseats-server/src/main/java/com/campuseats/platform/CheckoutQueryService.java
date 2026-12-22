package com.campuseats.platform;

import static com.campuseats.common.BusinessException.require;

import com.campuseats.infra.Db;
import com.campuseats.security.Actor;
import java.util.*;
import org.springframework.stereotype.Service;

/** User-scoped checkout read models, also used to read back transaction results. */
@Service
public class CheckoutQueryService {
  private final Db db;

  public CheckoutQueryService(Db db) {
    this.db = db;
  }

  public List<Map<String, Object>> list() {
    return list(null);
  }

  public List<Map<String, Object>> list(Long beforeId) {
    return list(beforeId, null);
  }

  public List<Map<String, Object>> list(Long beforeId, Integer limit) {
    int pageLimit = ListLimit.resolve(limit);
    require(beforeId == null || beforeId > 0, 400, "INVALID_CURSOR", "分页游标须为正整数");
    var args = new ArrayList<Object>();
    args.add(Actor.user().id());
    if (beforeId != null) args.add(beforeId);
    args.add(pageLimit);
    return db.rows(
        "SELECT c.id,c.state,c.total_cents,c.paid_at,c.created_at,c.expires_at,c.version,p.state"
            + " payment_state,p.close_requested payment_close_requested FROM checkout c LEFT JOIN"
            + " payment_intent p ON p.checkout_id=c.id WHERE c.user_id=?"
            + (beforeId == null ? "" : " AND c.id<?")
            + " ORDER BY c.id DESC LIMIT ?",
        args.toArray());
  }

  public Map<String, Object> byKey(String key) {
    var c =
        db.one("SELECT id FROM checkout WHERE user_id=? AND request_id=?", Actor.user().id(), key);
    require(c != null, 404, "NOT_FOUND", "结算单不存在");
    return detail(Db.id(c, "id"));
  }

  public Map<String, Object> detail(long id) {
    var c =
        db.one(
            "SELECT c.*,p.state payment_state,p.close_requested payment_close_requested FROM"
                + " checkout c LEFT JOIN payment_intent p ON p.checkout_id=c.id WHERE c.id=? AND"
                + " c.user_id=?",
            id,
            Actor.user().id());
    require(c != null, 404, "NOT_FOUND", "结算单不存在");
    c.remove("request_hash");
    var orders =
        db.rows(
            "SELECT o.*,s.name store_name FROM orders o JOIN store s ON s.id=o.store_id WHERE"
                + " o.checkout_id=? ORDER BY o.store_id",
            id);
    for (var order : orders) {
      order.remove("pickup_hash");
      order.remove("request_hash");
    }
    c.put("orders", orders);
    return c;
  }
}
