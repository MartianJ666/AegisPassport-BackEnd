package io.aegis.passport.oauth;

import io.aegis.passport.security.SecurityUtils;
import io.aegis.passport.session.SessionService;
import jakarta.servlet.http.HttpServletRequest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Objects;
import java.util.function.Predicate;
import lombok.RequiredArgsConstructor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.ObjectMapper;

/** Short-lived, purpose-separated browser handoffs. Lookups never extend expiry. */
@Component
@RequiredArgsConstructor
public class OAuthFlowTickets {
    enum Purpose { CONFIRM, CONSENT, SWITCH, HANDOFF }
    private static final long TTL_MS = 300_000L;
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final ObjectMapper JSON = new ObjectMapper();
    private final JdbcTemplate db;
    private final GrantProtection protection;

    private record Ticket(long expires, byte[] payload) {}
    private record Browser(String owner, Long ownerId, String subject, String client, String device, String servletId) {
        @Override public String toString() { return "Protected browser handoff"; }
    }

    private String tag(Purpose purpose, String key) {
        return protection.tag("flow/" + purpose.name(), key);
    }

    private String binding(Purpose purpose, String tag, long expires) {
        return "flow/" + purpose.name() + "/" + tag + "/" + expires;
    }

    String issue(Purpose purpose, Object entry) {
        byte[] random = new byte[32];
        RANDOM.nextBytes(random);
        String token = HexFormat.of().formatHex(random);
        store(purpose,token,entry);
        return token;
    }

    private void store(Purpose purpose, String token, Object entry) {
        long expires = System.currentTimeMillis() + TTL_MS;
        String tag = tag(purpose,token);
        byte[] encoded;
        try {
            encoded = JSON.writeValueAsBytes(entry);
        } catch (RuntimeException e) {
            throw new IllegalStateException("Cannot encode OAuth flow ticket");
        }
        byte[] payload = protection.encrypt(binding(purpose,tag,expires),encoded);
        db.update("INSERT INTO oauth_flow_ticket(lookup_tag,purpose,expires_ms,payload) VALUES(?,?,?,?)",
                tag,purpose.name(),expires,payload);
    }

    <T> T read(Purpose purpose, String token, Class<T> type, boolean consume) {
        if (token == null || !token.matches("[0-9a-f]{64}")) return null;
        return read(purpose,token,type,consume,entry -> true);
    }

    <T> T consumeIf(Purpose purpose, String token, Class<T> type, Predicate<T> matches) {
        if (token == null || !token.matches("[0-9a-f]{64}")) return null;
        return read(purpose,token,type,true,matches);
    }

    private <T> T read(Purpose purpose, String token, Class<T> type, boolean consume, Predicate<T> matches) {
        String tag = tag(purpose,token);
        var ticket = db.query("""
                SELECT expires_ms,payload FROM oauth_flow_ticket
                WHERE lookup_tag=? AND purpose=? AND expires_ms>?
                """, (rs,i) -> new Ticket(rs.getLong(1),rs.getBytes(2)),
                tag,purpose.name(),System.currentTimeMillis()).stream().findFirst().orElse(null);
        if (ticket == null) return null;
        T value;
        byte[] encoded = protection.decrypt(binding(purpose,tag,ticket.expires),ticket.payload);
        try {
            value = JSON.readValue(encoded,type);
        } catch (RuntimeException e) {
            throw new IllegalStateException("Invalid OAuth flow ticket");
        } finally {
            Arrays.fill(encoded,(byte)0);
        }
        if (!matches.test(value) || ticket.expires <= System.currentTimeMillis()) return null;
        // The conditional delete decides the only winner, including concurrent
        // requests in separate processes. Never return the earlier SELECT on a miss.
        if (consume && db.update("""
                DELETE FROM oauth_flow_ticket WHERE lookup_tag=? AND purpose=?
                  AND expires_ms=? AND expires_ms>?
                """,tag,purpose.name(),ticket.expires,System.currentTimeMillis()) != 1) return null;
        return value;
    }

    /** Called after browser validation, before SAS generates the pending consent state. */
    public static void prepare(HttpServletRequest request, String owner, Long ownerId, String subject, String client) {
        request.setAttribute(Browser.class.getName(),new Browser(owner,ownerId,subject,client,
                SessionService.sessionId(request),request.getSession(true).getId()));
    }

    /** Persist only if consent is actually needed, in the same transaction as the pending grant. */
    void bind(HttpServletRequest request, String state, String subject, String client) {
        if (request == null || !(request.getAttribute(Browser.class.getName()) instanceof Browser browser)
                || browser.device == null || browser.owner == null || browser.ownerId == null
                || !Objects.equals(browser.subject,subject) || !Objects.equals(browser.client,client)
                || !browser.device.equals(SessionService.sessionId(request))) {
            throw new org.springframework.security.oauth2.core.OAuth2AuthenticationException("access_denied");
        }
        store(Purpose.HANDOFF,state,browser);
        request.removeAttribute(Browser.class.getName());
    }

    public boolean takeBinding(HttpServletRequest request, String state, String subject, String client) {
        if (state == null || state.isBlank()) return false;
        var principal = SecurityUtils.currentPrincipal().orElse(null);
        if (principal == null) return false;
        String sid = SessionService.sessionId(request);
        var session = request.getSession(false);
        // After restart the servlet container can no longer resolve its old
        // session object. Still require proof of the exact original session cookie
        // AND a freshly authenticated principal on the original live device.
        String servletId = request.isRequestedSessionIdFromCookie() ? request.getRequestedSessionId() : null;
        if (session != null && (!session.isNew() || servletId == null)) servletId = session.getId();
        if (sid == null || servletId == null) return false;
        String verifiedCookie = servletId;
        return read(Purpose.HANDOFF,state,Browser.class,true,b ->
                b.owner.equals(principal.getUsername()) && b.ownerId.equals(principal.getId())
                && b.device.equals(sid) && b.servletId.equals(verifiedCookie)
                && Objects.equals(b.subject,subject) && Objects.equals(b.client,client)) != null;
    }

    @Scheduled(initialDelay = 60_000L, fixedDelay = 60_000L)
    @Transactional
    public void prune() {
        db.update("DELETE FROM oauth_flow_ticket WHERE expires_ms<=? LIMIT 1000",System.currentTimeMillis());
    }
}
