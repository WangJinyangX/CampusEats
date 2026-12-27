package com.campuseats.platform;

import com.campuseats.infra.Db;
import com.campuseats.security.AuthService;
import java.util.*;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.*;
import org.springframework.context.annotation.Profile;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionTemplate;

@Component
@Profile("demo")
@Order(20)
public class PlatformDemoSeed implements ApplicationRunner {
  private final Db db;
  private final AuthService auth;
  private final String password;
  private final TransactionTemplate transaction;

  private record Account(String username, String name, String role, Long store, long campus) {}

  public PlatformDemoSeed(
      Db db,
      AuthService auth,
      TransactionTemplate transaction,
      @Value("${campus.demo-admin-password}") String password) {
    this.db = db;
    this.auth = auth;
    this.password = password;
    this.transaction = transaction;
  }

  @Override
  public void run(ApplicationArguments args) {
    List<Account> accounts = new ArrayList<>();
    for (long store : List.of(1L, 2L, 3L, 4L)) {
      long campus = store <= 2 ? 1 : 2;
      accounts.add(new Account("manager" + store, "店长" + store, "SHOP_MANAGER", store, campus));
      accounts.add(new Account("operator" + store, "运营员" + store, "OPERATOR", store, campus));
    }
    for (long campus : List.of(1L, 2L)) {
      accounts.add(new Account("courier" + campus, "配送员" + campus, "DELIVERER", null, campus));
      accounts.add(new Account("courier" + campus + "b", "配送员" + campus + "B", "DELIVERER", null, campus));
    }
    // Password hashing can exhaust the transaction deadline on a busy host.
    Map<Account, String> encoded = new LinkedHashMap<>();
    for (Account account : accounts) {
      if (missing(account)) encoded.put(account, auth.encodePassword(password));
    }
    transaction.executeWithoutResult(status -> seed(encoded));
  }

  private boolean missing(Account account) {
    return db.count("SELECT COUNT(*) FROM employee WHERE username=?", account.username()) == 0;
  }

  private void seed(Map<Account, String> encoded) {
    db.update("INSERT IGNORE INTO campus(id,name) VALUES(2,'东校区')");
    db.update(
        "INSERT IGNORE INTO store(id,campus_id,name) VALUES(2,1,'校园轻食'),(3,2,'东区食堂'),(4,2,'东区面馆')");
    for (long campus : List.of(1L, 2L))
      for (String name : List.of("一号宿舍楼", "二号宿舍楼", "图书馆"))
        db.update("INSERT IGNORE INTO campus_building(campus_id,name) VALUES(?,?)", campus, name);
    for (long store : List.of(2L, 3L, 4L)) {
      if (db.count("SELECT COUNT(*) FROM category WHERE store_id=?", store) == 0) {
        long category =
            db.insert(
                "INSERT INTO category(store_id,name,type,sort,status) VALUES(?,'校园热餐',1,1,1)",
                store);
        db.insert(
            "INSERT INTO dish(store_id,name,category_id,price,status,default_quota,image)"
                + " VALUES(?,'番茄鸡蛋饭',?,12,1,100,'/demo-images/dish.svg')",
            store,
            category);
      }
    }
    encoded.forEach(
        (account, hash) -> {
          if (missing(account))
            db.insert(
                "INSERT INTO"
                    + " employee(name,username,password,role,store_id,campus_id,status,phone,sex,id_number,must_change_password)"
                    + " VALUES(?,?,?,?,?,?,1,'','','',true)",
                account.name(),
                account.username(),
                hash,
                account.role(),
                account.store(),
                account.campus());
        });
  }
}
