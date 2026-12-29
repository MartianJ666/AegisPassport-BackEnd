package io.aegis.passport.oauth;

import io.aegis.passport.contracts.PrincipalLinks;
import lombok.RequiredArgsConstructor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
@Transactional(propagation = Propagation.MANDATORY)
public class PrincipalAccountLinks implements PrincipalLinks {
    private final JdbcTemplate db;

    public void forget(String username) {
        db.update("DELETE FROM oauth_client_accounts WHERE owner_username=? OR app_username=?", username, username);
    }
    public void rename(String previous, String replacement) {
        db.update("UPDATE oauth_client_accounts SET owner_username=? WHERE owner_username=?", replacement, previous);
        db.update("UPDATE oauth_client_accounts SET app_username=? WHERE app_username=?", replacement, previous);
    }
}
