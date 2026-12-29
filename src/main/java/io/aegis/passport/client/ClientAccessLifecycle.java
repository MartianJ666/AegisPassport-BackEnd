package io.aegis.passport.client;

import io.aegis.passport.rbac.PolicyMember;
import java.util.HashMap;
import lombok.RequiredArgsConstructor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
public class ClientAccessLifecycle {
    private final OAuthClientRepository clients;
    private final JdbcTemplate db;

    public boolean permitted(String app,PolicyMember user) {
        return clients.findByClientId(app).map(c->ClientAccessPolicy.allowed(c,user)).orElse(false);
    }

    /** Retire personal grants and in-flight requests while retaining explicit denials. */
    @Transactional(propagation=Propagation.MANDATORY)
    public void revokePersonalGrants(Long uid) {
        db.update("""
            UPDATE access_review SET status='SUPERSEDED',decided_ms=?
            WHERE user_id=? AND status='PENDING'
            """,System.currentTimeMillis(),uid);
        String subject=uid.toString();
        for(var client:clients.lockPolicies()) {
            var allowed=ClientAccessPolicy.csv(client.getAllowedUsers());
            if(allowed.remove(subject))client.setAllowedUsers(String.join(",",allowed));
            var expirations=client.getAllowedUserExpirations();
            if(expirations!=null && expirations.containsKey(subject)) {
                var remaining=new HashMap<>(expirations);
                remaining.remove(subject);
                client.setAllowedUserExpirations(remaining);
            }
        }
    }
}
