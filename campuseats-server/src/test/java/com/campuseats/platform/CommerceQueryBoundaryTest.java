package com.campuseats.platform;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import com.campuseats.common.BusinessException;
import com.campuseats.infra.Db;
import com.campuseats.security.Actor;
import java.time.Clock;
import java.util.*;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

class CommerceQueryBoundaryTest {
  private final Db db = mock(Db.class);
  private final PlatformScope scope = mock(PlatformScope.class);
  private final CheckoutQueryService checkout = new CheckoutQueryService(db);
  private final FulfillmentQueryService fulfillment = new FulfillmentQueryService(db, scope, Clock.systemUTC());

  private void signIn(Actor actor) {
    SecurityContextHolder.getContext().setAuthentication(
        new UsernamePasswordAuthenticationToken(actor, null));
  }

  @AfterEach
  void signOut() {
    SecurityContextHolder.clearContext();
  }

  @Test
  void checkoutReadbackKeepsOwnershipAndRemovesInternalHashes() {
    signIn(new Actor(7, "USER", "USER", "fixture", false));
    var summary = new LinkedHashMap<String, Object>(Map.of("id", 15L, "request_hash", "internal"));
    var order = new LinkedHashMap<String, Object>(
        Map.of("id", 20L, "pickup_hash", "internal", "request_hash", "internal"));
    when(db.one(contains("c.user_id=?"), eq(15L), eq(7L))).thenReturn(summary);
    when(db.one(contains("c.user_id=?"), eq(16L), eq(7L))).thenReturn(null);
    when(db.rows(contains("o.checkout_id=?"), eq(15L))).thenReturn(List.of(order));

    assertEquals(Map.of("id", 15L, "orders", List.of(Map.of("id", 20L))), checkout.detail(15L));
    assertEquals("NOT_FOUND", assertThrows(BusinessException.class, () -> checkout.detail(16L)).code());
    verify(db, never()).rows(contains("o.checkout_id=?"), eq(16L));
  }

  @Test
  void checkoutRejectsNonUserAndInvalidPageBeforeDatabaseRead() {
    signIn(new Actor(7, "ADMIN", "ADMIN", "fixture", false));
    assertEquals("FORBIDDEN", assertThrows(BusinessException.class, () -> checkout.detail(15L)).code());
    signIn(new Actor(7, "USER", "USER", "fixture", false));
    assertEquals("INVALID_LIMIT", assertThrows(BusinessException.class, () -> checkout.list(null, 0)).code());
    assertEquals("INVALID_CURSOR", assertThrows(BusinessException.class, () -> checkout.list(0L, 1)).code());
    verifyNoInteractions(db);
  }

  @Test
  void fulfillmentReadKeepsCourierCampusAndCursorBoundaries() {
    signIn(new Actor(6, "ADMIN", "DELIVERER", "fixture", false, null, 2L));
    when(db.rows(contains("o.courier_id=? AND o.campus_id=?"), eq(6L), eq(2L), eq(20L), eq(5)))
        .thenReturn(List.of());
    assertTrue(fulfillment.orders(null, 20L, 5).isEmpty());
    verify(db).rows(contains("o.courier_id=? AND o.campus_id=? AND o.id<?"), eq(6L), eq(2L), eq(20L), eq(5));
    signIn(new Actor(6, "ADMIN", "DELIVERER", "fixture", false));
    assertEquals("FORBIDDEN", assertThrows(BusinessException.class, () -> fulfillment.orders(null)).code());
  }

  @Test
  void fulfillmentMerchantScopeIsCheckedBeforeQueryAndDetailProjection() {
    signIn(new Actor(8, "ADMIN", "MERCHANT", "fixture", false, 4L, 2L));
    var forbidden = new BusinessException(403, "FORBIDDEN", "fixture");
    when(scope.merchant(5L, false)).thenThrow(forbidden);
    when(scope.order(30L, false)).thenThrow(forbidden);
    assertEquals("FORBIDDEN", assertThrows(BusinessException.class, () -> fulfillment.orders(5L)).code());
    assertEquals("FORBIDDEN", assertThrows(BusinessException.class, () -> fulfillment.detail(30L)).code());
    verifyNoInteractions(db);
  }
  @Test
  void taskHistoryChecksMerchantScopeBeforeReadingRefundOrEvent() {
    var history = new JobHistoryQueryService(db, scope);
    var denied = new BusinessException(403, "FORBIDDEN", "fixture");
    when(scope.merchant(5L, false)).thenThrow(denied);
    when(scope.merchant(5L, true)).thenThrow(denied);
    assertEquals("FORBIDDEN", assertThrows(BusinessException.class, () -> history.refunds(5L)).code());
    assertEquals("FORBIDDEN", assertThrows(BusinessException.class, () -> history.events(5L)).code());
    verifyNoInteractions(db);
  }
}
