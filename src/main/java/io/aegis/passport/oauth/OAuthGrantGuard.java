package io.aegis.passport.oauth;

import io.aegis.passport.client.ClientAccessPolicy;
import io.aegis.passport.client.OAuthClientRepository;
import io.aegis.passport.client.entity.OAuthClient;
import io.aegis.passport.security.PassportUserPrincipal;
import io.aegis.passport.security.SessionProofs;
import io.aegis.passport.user.UserRepository;
import io.aegis.passport.user.entity.User;
import java.security.Principal;
import java.util.Objects;
import lombok.RequiredArgsConstructor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.*;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** Re-check the selected account and serialize issuance with account changes. */
@Service
@RequiredArgsConstructor
public class OAuthGrantGuard implements io.aegis.passport.contracts.IssuedTokenDeadline {
    private final UserRepository users;
    private final OAuthClientRepository clients;
    private final SessionProofs proofs;
    private final JdbcTemplate db;
    @org.springframework.beans.factory.annotation.Value("${passport.delivery.legacy-token-ttl-seconds:900}")
    private int legacySeconds;

    /** Cover pre-upgrade tokens even if a client is later removed or its TTL shortened. */
    @org.springframework.context.event.EventListener(org.springframework.boot.context.event.ApplicationReadyEvent.class)
    @Transactional
    public void noteExistingClients() {
        long seconds=Math.max(Math.max(900,legacySeconds),Objects.requireNonNullElse(clients.maxTokenTtl(),900));
        // Passport account ids start at 1. Zero holds only the deployment-wide high-water mark.
        recordDeadline(0L,System.currentTimeMillis()+seconds*1000L);
    }

    /** The account row is already locked by the lifecycle transaction. */
    public long waitUntil(Long uid) {
        long global=Objects.requireNonNullElse(db.queryForObject(
                "SELECT MAX(expires_ms) FROM issued_token_deadline WHERE user_id=0",Long.class),0L);
        long individual=db.queryForList("SELECT expires_ms FROM issued_token_deadline WHERE user_id=? FOR UPDATE",
                Long.class,uid).stream().findFirst().orElse(0L);
        // Include the configured upper bound and resource-server clock tolerance.
        long fallback=System.currentTimeMillis()+Math.max(900,Objects.requireNonNullElse(clients.maxTokenTtl(),900))*1000L;
        return Math.max(fallback,Math.max(global,individual))+60_000L;
    }

    private void recordDeadline(Long uid,long expiry) {
        db.update("""
            INSERT INTO issued_token_deadline(user_id,expires_ms) VALUES(?,?)
            ON DUPLICATE KEY UPDATE expires_ms=GREATEST(expires_ms,VALUES(expires_ms))
            """,uid,expiry);
    }

    private OAuthClient client(OAuth2Authorization grant) {
        try {
            return clients.findById(Long.parseLong(grant.getRegisteredClientId()))
                    .filter(OAuthClient::isEnabled).orElse(null);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static PassportUserPrincipal identity(OAuth2Authorization grant) {
        Object value = grant.getAttribute(Principal.class.getName());
        return value instanceof Authentication auth && auth.isAuthenticated()
                && auth.getPrincipal() instanceof PassportUserPrincipal principal ? principal : null;
    }

    private static boolean machine(OAuth2Authorization grant) {
        return AuthorizationGrantType.CLIENT_CREDENTIALS.equals(grant.getAuthorizationGrantType());
    }

    private static boolean eligible(OAuth2Authorization grant, PassportUserPrincipal principal,
                                    User user, OAuthClient client) {
        return user != null && !user.isNeedsSetup() && principal != null && client != null
                && Objects.equals(principal.getId(), user.getId())
                && Objects.equals(grant.getPrincipalName(), user.getUsername())
                && Objects.equals(principal.getUsername(), user.getUsername())
                && Objects.equals(principal.getPassword(), user.getPassword())
                && principal.getAccessVersion() == user.getAccessVersion()
                && ClientAccessPolicy.allowed(client, user);
    }

    private static OAuth2AuthenticationException denied(boolean interactive) {
        return new OAuth2AuthenticationException(interactive
                ? OAuth2ErrorCodes.ACCESS_DENIED : OAuth2ErrorCodes.INVALID_GRANT);
    }

    @Transactional(readOnly = true)
    public boolean current(OAuth2Authorization grant) {
        var client = client(grant);
        if (machine(grant)) return client != null;
        var principal = identity(grant);
        if (principal == null) return false;
        return eligible(grant, principal, users.findById(principal.getId()).orElse(null), client);
    }

    /**
     * Hold the same short row lock as AccountLifecycle until the grant has been stored.
     * No remote calls are made under this lock. A refresh uses the original validated
     * identity and version. The browser's session is checked only during authorization.
     */
    @Transactional
    public void store(OAuth2Authorization grant, boolean interactive, String sid, Runnable write) {
        if (machine(grant)) {
            if (interactive || client(grant) == null) throw denied(interactive);
            write.run();
            return;
        }
        var principal = identity(grant);
        if (principal == null || principal.getId() == null) throw denied(interactive);
        var user = users.lockById(principal.getId()).orElse(null);
        if (!eligible(grant, principal, user, client(grant))
                || interactive && proofs.needsSecondFactor(principal.getId(), sid)) {
            throw denied(interactive);
        }
        var access = grant.getAccessToken();
        if (access != null && !access.isInvalidated()) {
            var expiry = access.getToken().getExpiresAt();
            if (expiry == null) throw denied(false);
            recordDeadline(user.getId(),expiry.toEpochMilli());
        }
        write.run();
    }
}
