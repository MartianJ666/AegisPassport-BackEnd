package io.aegis.passport.config;

import java.time.Duration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.cache.CacheManager;
import org.springframework.cache.concurrent.ConcurrentMapCacheManager;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.cache.RedisCacheConfiguration;
import org.springframework.data.redis.cache.RedisCacheManager;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.serializer.JacksonJsonRedisSerializer;
import org.springframework.data.redis.serializer.RedisSerializationContext;

/**
 * General purpose caches. Uses Redis in docker and a
 * simple in-memory {@link ConcurrentMapCacheManager} locally so the app runs
 * without external services during development.
 */
@Configuration
public class CacheConfig {

    // The role dictionary has its own bounded format. Never cache per-user grants here.
    public static final String USER_BY_NAME = "userByName";
    public static final String CLIENT_BY_ID = "clientById";

    @Bean
    @ConditionalOnProperty(name = "passport.cache.provider", havingValue = "memory", matchIfMissing = true)
    public CacheManager memoryCacheManager() {
        // No explicit names → caches are created on demand, matching the Redis
        // manager's behaviour so both profiles resolve the same cache names.
        return new ConcurrentMapCacheManager();
    }

    @Bean
    @ConditionalOnProperty(name = "passport.cache.provider", havingValue = "redis")
    public CacheManager redisCacheManager(RedisConnectionFactory connectionFactory) {
        // Keep the cache JSON-only. Only primitive values, lists and maps cross this boundary.
        var serializer = new JacksonJsonRedisSerializer<>(Object.class);

        RedisCacheConfiguration config = RedisCacheConfiguration.defaultCacheConfig()
                // Isolate the JSON format from entries written by older serializers.
                .computePrefixWith(name -> "aegis-passport::json-v2::" + name + "::")
                .entryTtl(Duration.ofMinutes(30))
                .disableCachingNullValues()
                .serializeValuesWith(RedisSerializationContext.SerializationPair.fromSerializer(serializer));

        return RedisCacheManager.builder(connectionFactory)
                .cacheDefaults(config)
                .build();
    }
}
