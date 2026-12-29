package io.aegis.passport.oauth;

import static io.aegis.passport.oauth.OAuthFlowTickets.Purpose.CONFIRM;
import java.time.Instant;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

@Component
@RequiredArgsConstructor
public class AccountConfirmTokenService {
    private final OAuthFlowTickets tickets;

    public record Entry(String authorizeUrl, String clientId, String username, Instant createdAt) {
        @Override public String toString() { return "Protected AccountConfirm request"; }
    }

    public String create(String clientId, String username, String authorizeUrl) {
        return tickets.issue(CONFIRM,new Entry(authorizeUrl,clientId,username,Instant.now()));
    }

    public Entry get(String token) {
        return tickets.read(CONFIRM,token,Entry.class,false);
    }

    public Entry consume(String token) {
        return tickets.read(CONFIRM,token,Entry.class,true);
    }
}
