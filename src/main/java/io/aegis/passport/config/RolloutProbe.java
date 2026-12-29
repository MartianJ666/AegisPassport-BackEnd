package io.aegis.passport.config;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.availability.ApplicationAvailability;
import org.springframework.boot.availability.ReadinessState;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/** Identify the actual JVM behind the proxy without adding a public health endpoint. */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 10)
@ConditionalOnProperty(name = "passport.rollout.probe")
class RolloutProbe extends OncePerRequestFilter {
    private final byte[] probe;
    private final String instance = UUID.randomUUID().toString();
    private final ApplicationAvailability availability;
    private final JdbcOperations db;
    private final RoleCodeCache roleCache;

    RolloutProbe(@Value("${passport.rollout.probe}") String value, ApplicationAvailability availability,
                 JdbcOperations db, RoleCodeCache roleCache) {
        if (!value.matches("[a-f0-9]{64}")) throw new IllegalArgumentException("Invalid rollout probe configuration");
        this.probe = value.getBytes(StandardCharsets.US_ASCII);
        this.availability = availability;
        this.db = db;
        this.roleCache = roleCache;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        String given = request.getHeader("X-Passport-Probe");
        if (given != null && given.length() == probe.length && "GET".equals(request.getMethod())
                && "/.well-known/openid-configuration".equals(request.getRequestURI())
                && MessageDigest.isEqual(probe, given.getBytes(StandardCharsets.US_ASCII))) {
            response.setHeader("Cache-Control", "private, no-store");
            try {
                if (availability.getReadinessState() != ReadinessState.ACCEPTING_TRAFFIC
                        || !Integer.valueOf(1).equals(db.queryForObject("SELECT 1", Integer.class))) {
                    response.setStatus(503);
                    return;
                }
            } catch (DataAccessException unavailable) {
                response.setStatus(503);
                return;
            }
            response.setHeader("X-Passport-Instance", instance);
            if (roleCache.enabled()) response.setHeader("X-Passport-Role-Cache", roleCache.statistics());
        }
        chain.doFilter(request, response);
    }
}
