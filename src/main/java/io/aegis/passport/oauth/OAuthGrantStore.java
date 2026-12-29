package io.aegis.passport.oauth;

import io.aegis.passport.session.SessionService;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.*;
import java.util.stream.Stream;
import lombok.RequiredArgsConstructor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.*;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

/**
 * One encrypted row per grant family. SAS copies attributes via OAuth2Authorization.from,
 * so a loaded grant can only update the revision it read. Neither a concurrent refresh
 * nor a late save after revocation can re-create a previously issued family.
 */
@Service
@Transactional
@RequiredArgsConstructor
public class OAuthGrantStore {
    private final JdbcTemplate db;
    private final GrantCodec codec;
    private final GrantProtection protection;
    private final OAuthFlowTickets tickets;
    private static final long PENDING_MS = 10 * 60_000L;
    private static final String COLUMNS = """
        grant_id,revision,registered_id,user_id,principal_tag,device_tag,state_tag,code_tag,
        access_tag,refresh_tag,id_tag,expires_ms
        """;

    private record Row(String id, long revision, long client, Long user, String principal, String device,
                       String state, String code, String access, String refresh, String idToken, long expires) {
        static Row read(ResultSet rs) throws SQLException {
            return new Row(rs.getString("grant_id"), rs.getLong("revision"), rs.getLong("registered_id"),
                    rs.getObject("user_id", Long.class), rs.getString("principal_tag"), rs.getString("device_tag"),
                    rs.getString("state_tag"), rs.getString("code_tag"), rs.getString("access_tag"),
                    rs.getString("refresh_tag"), rs.getString("id_tag"), rs.getLong("expires_ms"));
        }

        String binding() {
            // All fields are server-generated identifiers, numeric values or fixed-width tags.
            return String.join("/", id, Long.toString(revision), Long.toString(client), String.valueOf(user),
                    principal, device, state, code, access, refresh, idToken, Long.toString(expires));
        }
    }

    private static OAuth2AuthenticationException denied() {
        return new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_GRANT);
    }

    private String tokenTag(GrantCodec.Token token) {
        return token == null ? null : protection.tag("token", token.value());
    }

    private Row index(String id, long revision, long client, GrantCodec.Grant grant) {
        long expiry = Stream.of(grant.code(), grant.access(), grant.refresh(), grant.idToken())
                .filter(Objects::nonNull).mapToLong(t -> Instant.parse(t.expires()).toEpochMilli())
                .max().orElse(System.currentTimeMillis() + PENDING_MS);
        return new Row(id, revision, client, grant.person() == null ? null : grant.person().uid(),
                grant.person() == null ? null : protection.tag("principal", grant.name()),
                protection.tag("device", grant.device()), protection.tag("token", grant.state()),
                tokenTag(grant.code()), tokenTag(grant.access()), tokenTag(grant.refresh()),
                tokenTag(grant.idToken()), expiry);
    }

    public void save(OAuth2Authorization auth) {
        Long expected = auth.getAttribute(GrantCodec.REVISION);
        boolean machine = AuthorizationGrantType.CLIENT_CREDENTIALS.equals(auth.getAuthorizationGrantType());
        String device = auth.getAttribute(GrantCodec.DEVICE);
        if (!machine && auth.getAccessToken() == null && auth.getRefreshToken() == null) {
            // A switched subject may use another account's verified browser. Bind
            // the grant to that browser, never to an arbitrary token endpoint cookie.
            String browser = RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes r
                    ? SessionService.sessionId(r.getRequest()) : null;
            if (browser == null || device != null && !device.equals(browser)
                    || db.queryForList("""
                        SELECT id FROM auth_sessions WHERE id=? AND revoked_at IS NULL
                        AND expires_at>CURRENT_TIMESTAMP FOR UPDATE
                        """, String.class, browser).isEmpty()) throw denied();
            device = browser;
        }
        if (!machine && (device == null || expected == null && auth.getAccessToken() != null)) throw denied();
        var grant = codec.capture(auth, device);
        Row next = index(auth.getId(), expected == null ? 1 : expected + 1,
                Long.parseLong(auth.getRegisteredClientId()), grant);
        byte[] payload = codec.seal(grant, next.binding());
        String action;
        if (expected == null) {
            if (grant.state() != null && next.code == null && !machine) {
                if (grant.request() == null) throw denied();
                tickets.bind(RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes r
                        ? r.getRequest() : null, grant.state(), grant.name(), grant.request().client());
            }
            db.update("INSERT INTO oauth_grant (" + COLUMNS + ",payload) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    next.id, next.revision, next.client, next.user, next.principal, next.device, next.state,
                    next.code, next.access, next.refresh, next.idToken, next.expires, payload);
            action = machine ? "CLIENT_TOKEN" : next.code == null ? "PENDING_CONSENT" : "CODE_ISSUED";
        } else {
            var previous = db.query("SELECT " + COLUMNS + " FROM oauth_grant WHERE grant_id=? FOR UPDATE",
                    (rs, i) -> Row.read(rs), next.id).stream().findFirst().orElseThrow(OAuthGrantStore::denied);
            if (previous.revision != expected || previous.expires <= System.currentTimeMillis()
                    || previous.client != next.client || !Objects.equals(previous.user, next.user)
                    || !Objects.equals(previous.principal, next.principal)
                    || !Objects.equals(previous.device, next.device)) throw denied();
            if (previous.refresh != null && !previous.refresh.equals(next.refresh)) {
                db.update("INSERT INTO oauth_grant_used(refresh_tag,grant_id,expires_ms) VALUES(?,?,?)",
                        previous.refresh, previous.id, previous.expires);
                action = "REFRESH_ROTATED";
            } else if (grant.refresh() != null && grant.refresh().invalid()
                    || grant.access() != null && grant.access().invalid()
                    || grant.code() != null && grant.code().invalid() && grant.access() == null) {
                action = "TOKEN_INVALIDATED";
            } else if (previous.code == null && next.code != null) {
                action = "CODE_ISSUED";
            } else {
                action = "TOKEN_ISSUED";
            }
            int changed = db.update("""
                UPDATE oauth_grant SET revision=?,state_tag=?,code_tag=?,access_tag=?,refresh_tag=?,
                  id_tag=?,expires_ms=?,payload=? WHERE grant_id=? AND revision=?
                """, next.revision, next.state, next.code, next.access, next.refresh, next.idToken,
                    next.expires, payload, next.id, expected);
            if (changed != 1) throw denied();
        }
        audit(next, action);
    }

    private void audit(Row row, String action) {
        db.update("""
            INSERT INTO oauth_grant_event(grant_id,revision,registered_id,user_id,action_name,occurred_ms)
            VALUES(?,?,?,?,?,?)
            """, row.id, row.revision, row.client, row.user, action, System.currentTimeMillis());
    }

    public OAuth2Authorization findById(String id) {
        return lookup("grant_id=?", id);
    }

    public OAuth2Authorization findByToken(String value, OAuth2TokenType type) {
        if (value == null || value.isBlank()) return null;
        String tag = protection.tag("token", value);
        if (type == null) {
            return lookup("(state_tag=? OR code_tag=? OR access_tag=? OR refresh_tag=? OR id_tag=?)",
                    tag,tag,tag,tag,tag);
        }
        return switch (type.getValue()) {
            case "state" -> lookup("state_tag=?", tag);
            case "code" -> lookup("code_tag=?", tag);
            case "access_token" -> lookup("access_tag=?", tag);
            case "id_token" -> lookup("id_tag=?", tag);
            case "refresh_token" -> {
                var found = lookup("refresh_tag=?", tag);
                if (found == null) revokeReplayedFamily(tag);
                yield found;
            }
            default -> null;
        };
    }

    private void revokeReplayedFamily(String tag) {
        // Introspection, revocation or another client must not trigger a family
        // logout. Only a verified client presenting its own spent refresh token.
        if (!(SecurityContextHolder.getContext().getAuthentication() instanceof OAuth2ClientAuthenticationToken token)
                || !token.isAuthenticated() || token.getRegisteredClient() == null) return;
        String client = token.getRegisteredClient().getId();
        var ids = db.queryForList("""
            SELECT grant_id FROM oauth_grant_used WHERE refresh_tag=? AND expires_ms>?
            """, String.class, tag, System.currentTimeMillis());
        for (String id : ids) revoke("REPLAY_REVOKED", "grant_id=? AND registered_id=?", id, Long.parseLong(client));
    }

    private OAuth2Authorization lookup(String predicate, Object... params) {
        var results = db.query("SELECT " + COLUMNS + ",payload FROM oauth_grant WHERE " + predicate,
                (rs,i) -> new AbstractMap.SimpleImmutableEntry<>(Row.read(rs),rs.getBytes("payload")), params);
        if (results.size() != 1) return null;
        var entry = results.getFirst();
        Row row = entry.getKey();
        if (row.expires <= System.currentTimeMillis()) return null;
        var grant = codec.restore(row.id,row.revision,row.client,row.binding(),entry.getValue());
        if (grant == null) revoke("POLICY_REVOKED", "grant_id=? AND revision=?", row.id,row.revision);
        return grant;
    }

    public void remove(OAuth2Authorization auth) {
        revoke("REMOVED", "grant_id=?", auth.getId());
    }

    public int revokeBySession(String sid) {
        return revoke("DEVICE_REVOKED", "device_tag=?", protection.tag("device", sid));
    }

    public int revokeByPrincipal(String name, Long client) {
        String tag = protection.tag("principal", name);
        if (client == null) return revoke("USER_REVOKED", "principal_tag=?", tag);
        return revoke("CONSENT_REVOKED", "principal_tag=? AND registered_id=?", tag, client);
    }

    public int revokeAllExceptSession(String sid) {
        if (sid == null) return revoke("GLOBAL_REVOKED", "1=1");
        return revoke("GLOBAL_REVOKED", "(device_tag IS NULL OR device_tag<>?)", protection.tag("device", sid));
    }

    private int revoke(String action, String predicate, Object... params) {
        var affected = db.query("SELECT " + COLUMNS + " FROM oauth_grant WHERE " + predicate
                + " ORDER BY grant_id FOR UPDATE", (rs, i) -> Row.read(rs), params);
        for (Row row : affected) {
            if (db.update("DELETE FROM oauth_grant WHERE grant_id=? AND revision=?", row.id, row.revision) != 1)
                throw new IllegalStateException("Concurrent grant revocation");
            audit(row,action);
        }
        return affected.size();
    }

    /** Keep periodic cleanup transactions bounded, including after an outage. */
    @Scheduled(initialDelay = 600_000L, fixedDelay = 600_000L)
    public void cleanup() {
        long now = System.currentTimeMillis();
        db.update("DELETE FROM oauth_grant_used WHERE expires_ms<=? LIMIT 500", now);
        db.update("DELETE FROM oauth_grant WHERE expires_ms<=? LIMIT 500", now);
        db.update("DELETE FROM oauth_grant_event WHERE occurred_ms<? LIMIT 1000", now - 90L*86_400_000);
    }
}
