package io.aegis.passport.config;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import static io.aegis.passport.config.RoleCodeCache.*;

import java.time.Clock;
import java.time.Instant;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;
import org.springframework.transaction.support.TransactionSynchronizationManager;

class RoleCodeCacheTests {
    private static final String SECRET = "3a".repeat(32);
    private static final Map<Long,String> CODES = Map.of(11L, "role:read", 42L, "client:write");
    private final StringRedisTemplate redis = mock(StringRedisTemplate.class);
    @SuppressWarnings("unchecked")
    private final ValueOperations<String, String> ops = mock(ValueOperations.class);
    private final Clock time = mock(Clock.class);
    private final AtomicReference<String> stored = new AtomicReference<>("");
    private final RoleCodeCache cache = new RoleCodeCache(redis, true, "redis", SECRET, time);

    @BeforeEach void redisFixture() {
        when(time.instant()).thenReturn(Instant.ofEpochSecond(1234567L));
        when(time.millis()).thenReturn(1234567000L);
        when(redis.opsForValue()).thenReturn(ops);
        when(ops.get(KEY, 0, LIMIT)).thenAnswer(call -> stored.get());
        doAnswer(call -> {stored.set(call.getArgument(1)); return null;})
                .when(ops).set(eq(KEY), anyString(), eq(TTL));
    }

    @Test void disabledCacheNeverConnectsAndEnabledCacheRequiresAnIndependentKey() {
        var local = new RoleCodeCache(redis, false, "memory", "");
        assertEquals(CODES, local.get(Set.of(11L), () -> CODES));
        local.warm(CODES);
        verifyNoInteractions(redis);
        assertThrows(IllegalArgumentException.class, () -> new RoleCodeCache(redis, true, "memory", SECRET));
        for (String invalid : new String[]{"", "00", "x".repeat(64)})
            assertThrows(IllegalArgumentException.class, () -> new RoleCodeCache(redis, true, "redis", invalid));
    }

    @Test void roundTripUsesOneExpiringKeyAndNoDatabaseReadOnHit() {
        assertEquals(CODES, cache.get(Set.of(11L), () -> CODES));
        verify(ops).set(eq(KEY), anyString(), eq(TTL));
        assertEquals(300, TTL.toSeconds());
        assertTrue(stored.get().endsWith("\n11=role:read\n42=client:write"));
        assertFalse(stored.get().contains(SECRET));
        var result = cache.get(Set.of(42L), () -> fail("unexpected database trip"));
        assertEquals(CODES, result);
        assertThrows(UnsupportedOperationException.class, () -> result.put(29L, "extra"));
        assertEquals("1,1,1,0,0", cache.statistics());
    }

    @Test void invalidEntriesCannotSupplyCapabilitiesAndAreRepaired() {
        cache.warm(CODES);
        var good = stored.get();
        for (String bad : new String[]{"x", "0".repeat(65), "x".repeat(LIMIT + 1),
                good.replace("role:read", "role:write"), good.replace("11=", "77=")}) {
            stored.set(bad);
            assertEquals(CODES, cache.get(Set.of(11L), () -> CODES));
            assertEquals(good, stored.get());
        }
        var other = new RoleCodeCache(redis, true, "redis", "ac".repeat(32), time);
        var changed = Map.of(11L, "role:delete");
        assertEquals(changed, other.get(Set.of(11L), () -> changed));
        assertEquals("0,1,1,0,1", other.statistics());
    }

    @Test void expiredReplayedOrIncompleteDictionaryIsRebuiltFromTheCurrentCatalog() {
        cache.warm(CODES);
        when(time.instant()).thenReturn(Instant.ofEpochSecond(1234867L));
        var updated = Map.of(11L, "role:read");
        assertEquals(updated, cache.get(Set.of(11L), () -> updated));
        assertEquals(CODES, cache.get(Set.of(42L), () -> CODES));
        when(time.instant()).thenReturn(Instant.ofEpochSecond(1234866L));
        assertEquals(updated, cache.get(Set.of(11L), () -> updated));
        assertEquals("1,3,4,0,0", cache.statistics());
    }

    @Test void transportFailureBypassesForFiveSecondsThenRecovers() {
        cache.warm(CODES);
        when(ops.get(KEY, 0, LIMIT)).thenThrow(new DataAccessResourceFailureException("fixture"))
                .thenReturn(stored.get());
        assertEquals(CODES, cache.get(Set.of(11L), () -> CODES));
        when(time.millis()).thenReturn(1234571999L);
        assertEquals(CODES, cache.get(Set.of(42L), () -> CODES));
        when(time.millis()).thenReturn(1234572000L);
        assertEquals(CODES, cache.get(Set.of(11L), () -> fail("should have recovered")));
        assertEquals("2,0,1,1,1", cache.statistics());
    }

    @Test void databaseFailureNeverUsesIncompleteDataAndWriteFailureKeepsGoodData() {
        cache.warm(CODES);
        assertThrows(DataAccessResourceFailureException.class, () ->
                cache.get(Set.of(100L), () -> {throw new DataAccessResourceFailureException("fixture");}));
        stored.set("");
        doThrow(new DataAccessResourceFailureException("fixture")).when(ops).set(eq(KEY), anyString(), eq(TTL));
        assertEquals(CODES, cache.get(Set.of(11L), () -> CODES));
        assertThrows(DataAccessResourceFailureException.class, () ->
                cache.get(Set.of(11L), () -> {throw new DataAccessResourceFailureException("fixture");}));
        assertEquals("1,2,1,1,1", cache.statistics());
    }

    @Test void neverPublishUncommittedOrUnencodableCapabilities() {
        TransactionSynchronizationManager.setActualTransactionActive(true);
        try {
            assertEquals(CODES, cache.get(Set.of(42L), () -> CODES));
        } finally {
            TransactionSynchronizationManager.clear();
        }
        cache.warm(Map.of(0L, "zero"));
        cache.warm(Map.of(5L, "user:read\n99=wrong"));
        cache.warm(Map.of(23L, "x".repeat(101)));
        verify(ops, never()).set(anyString(), anyString(), eq(TTL));
    }
}
