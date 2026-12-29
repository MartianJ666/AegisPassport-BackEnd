package io.aegis.passport.config;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.Supplier;
import java.util.regex.Pattern;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionSynchronizationManager;

/**
 * One bounded, signed dictionary of immutable permission IDs and codes per deployment.
 * The caller supplies the current IDs from the database on every resolution.
 * No user ID, membership edge, grant, scope or authorization result is stored here.
 */
@Component
public final class RoleCodeCache {
    static final String KEY = "aegis-passport::role-codes::v1::dictionary";
    static final Duration TTL = Duration.ofMinutes(5);
    static final int LIMIT = 32 * 1024;
    private static final int MAX_CODES = 256;
    private static final Pattern CODE = Pattern.compile("[A-Za-z0-9_.:-]{1,100}");
    private static final String ALGORITHM = "HmacSHA256";
    private final StringRedisTemplate redis;
    private final SecretKeySpec key;
    private final Clock clock;
    private final AtomicLong retryAfter = new AtomicLong();
    private final LongAdder hits = new LongAdder(), misses = new LongAdder(), writes = new LongAdder();
    private final LongAdder bypasses = new LongAdder(), failures = new LongAdder();

    @Autowired
    public RoleCodeCache(StringRedisTemplate redis,
            @Value("${passport.role-cache.enabled:false}") boolean enabled,
            @Value("${passport.cache.provider:memory}") String provider,
            @Value("${passport.role-cache.signing-key:}") String secret) {
        this(redis, enabled, provider, secret, Clock.systemUTC());
    }

    RoleCodeCache(StringRedisTemplate redis, boolean enabled, String provider, String secret, Clock clock) {
        this.redis = redis;
        this.clock = clock;
        if (enabled && (!"redis".equals(provider) || !secret.matches("[0-9a-f]{64}"))) {
            throw new IllegalArgumentException("Role cache requires Redis and an independent 32-byte signing key");
        }
        key = enabled ? new SecretKeySpec(HexFormat.of().parseHex(secret), ALGORITHM) : null;
    }

    public boolean enabled() {
        return key != null;
    }

    String statistics() {
        return hits.sum() + "," + misses.sum() + "," + writes.sum() + "," + bypasses.sum() + "," + failures.sum();
    }

    public Map<Long, String> get(Set<Long> required, Supplier<Map<Long, String>> database) {
        if (!enabled() || clock.millis() < retryAfter.get()) {
            bypasses.increment();
            return database.get();
        }
        String value;
        try {
            // GETRANGE includes its end offset. The extra byte distinguishes an oversized entry.
            value = redis.opsForValue().get(KEY, 0L, LIMIT);
        } catch (RuntimeException unavailableRedis) {
            failed();
            return database.get();
        }
        if (value != null && !value.isEmpty()) {
            try {
                var cached = decode(value);
                if (cached != null && cached.keySet().containsAll(required)) {
                    hits.increment();
                    return cached;
                }
            } catch (IllegalArgumentException badRecord) {
                // A malformed value is a miss. Replace it only with a complete database result.
                failures.increment();
            }
        }
        misses.increment();
        var fresh = database.get();
        if (fresh.keySet().containsAll(required)) publish(fresh);
        return fresh;
    }

    /** Called once after seeding, also for a standby JVM where seeding is disabled. */
    public void warm(Map<Long, String> authoritative) {
        if (enabled() && publish(authoritative)) get(authoritative.keySet(), () -> authoritative);
    }

    private boolean publish(Map<Long, String> dictionary) {
        // Never export a write transaction's uncommitted catalog to another process.
        if (TransactionSynchronizationManager.isActualTransactionActive()
                && !TransactionSynchronizationManager.isCurrentTransactionReadOnly()) return false;
        if (dictionary.isEmpty() || dictionary.size() > MAX_CODES) return false;
        var body = new StringBuilder().append(clock.instant().getEpochSecond());
        for (var item : new TreeMap<>(dictionary).entrySet()) {
            if (item.getKey() <= 0 || !CODE.matcher(item.getValue()).matches()) return false;
            body.append('\n').append(item.getKey()).append('=').append(item.getValue());
        }
        var encoded = HexFormat.of().formatHex(sign(body.toString())) + "\n" + body;
        if (encoded.length() > LIMIT) return false;
        try {
            redis.opsForValue().set(KEY, encoded, TTL);
            writes.increment();
            return true;
        } catch (RuntimeException unavailableRedis) {
            failed();
            return false;
        }
    }

    private void failed() {
        failures.increment();
        retryAfter.accumulateAndGet(clock.millis() + 5000L, Math::max);
    }

    private byte[] sign(String body) {
        try {
            var mac = Mac.getInstance(ALGORITHM);
            mac.init(key);
            mac.update((KEY + "\n").getBytes(StandardCharsets.UTF_8));
            return mac.doFinal(body.getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException cause) {
            throw new IllegalStateException("Cannot authenticate role dictionary", cause);
        }
    }

    private Map<Long, String> decode(String value) {
        if (value.length() > LIMIT || value.length() < 67 || value.charAt(64) != '\n')
            throw new IllegalArgumentException();
        var body = value.substring(65);
        var signature = HexFormat.of().parseHex(value, 0, 64);
        if (!MessageDigest.isEqual(signature, sign(body))) throw new IllegalArgumentException();
        var lines = body.split("\n", MAX_CODES + 2);
        if (lines.length < 2 || lines.length > MAX_CODES + 1) throw new IllegalArgumentException();
        long issued = Long.parseLong(lines[0]);
        long now = clock.instant().getEpochSecond();
        if (issued > now || issued <= now - TTL.toSeconds()) return null;
        var result = new HashMap<Long, String>();
        for (int i = 1; i < lines.length; i++) {
            int separator = lines[i].indexOf('=');
            if (separator <= 0) throw new IllegalArgumentException();
            long id = Long.parseLong(lines[i].substring(0, separator));
            var code = lines[i].substring(separator + 1);
            if (id <= 0 || !CODE.matcher(code).matches() || result.put(id, code) != null)
                throw new IllegalArgumentException();
        }
        return Map.copyOf(result);
    }
}
