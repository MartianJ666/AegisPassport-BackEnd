package io.aegis.passport.consent;

import lombok.RequiredArgsConstructor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
public class ConsentLifecycle implements io.aegis.passport.contracts.PrincipalConsents {
    private final JdbcTemplate db;

    /** Keep the member's approvals attached to the renamed account. */
    @Transactional(propagation=Propagation.MANDATORY)
    public void rename(String previous, String replacement) {
        db.update("UPDATE oauth_consents SET principal_name=? WHERE principal_name=?", replacement, previous);
    }

    /** Forget the member's approvals in the account-change transaction. */
    @Transactional(propagation=Propagation.MANDATORY)
    public void forget(String username) {
        db.update("DELETE FROM oauth_consents WHERE principal_name=?",username);
    }
}
