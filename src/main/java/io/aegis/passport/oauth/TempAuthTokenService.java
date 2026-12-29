package io.aegis.passport.oauth;

import static io.aegis.passport.oauth.OAuthFlowTickets.Purpose.SWITCH;
import io.aegis.passport.security.PassportUserPrincipal;
import io.aegis.passport.user.entity.User;
import java.time.Instant;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

@Component
@RequiredArgsConstructor
public class TempAuthTokenService {
    private final OAuthFlowTickets tickets;
    private final GrantProtection protection;

    public record Entry(String clientId, String username, Instant createdAt,
                        Long uid, long accessVersion, String credentialTag) {
        @Override public String toString() { return "Protected TempAuth request"; }
    }

    public String create(String clientId, PassportUserPrincipal principal) {
        return tickets.issue(SWITCH,new Entry(clientId,principal.getUsername(),Instant.now(),
                principal.getId(),principal.getAccessVersion(),protection.tag("switch-credential",principal.getPassword())));
    }

    public boolean matches(Entry entry, User user) {
        return user != null && entry.uid().equals(user.getId()) && entry.username().equals(user.getUsername())
                && entry.accessVersion() == user.getAccessVersion() && entry.credentialTag() != null
                && entry.credentialTag().equals(protection.tag("switch-credential",user.getPassword()));
    }

    public Entry get(String token) {
        return tickets.read(SWITCH,token,Entry.class,false);
    }

    public Entry consume(String token) {
        return tickets.read(SWITCH,token,Entry.class,true);
    }
}
