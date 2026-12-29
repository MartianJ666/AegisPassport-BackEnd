package io.aegis.passport.oauth;

import static io.aegis.passport.oauth.OAuthFlowTickets.Purpose.CONSENT;
import java.time.Instant;
import java.util.List;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

@Component
@RequiredArgsConstructor
public class ConsentTokenService {
    private final OAuthFlowTickets tickets;

    public record Entry(String clientId, List<String> scopes, String state, String username, Instant createdAt,
                        Long browserId, String sessionId, Long subjectId) {
        @Override public String toString() { return "Protected Consent request"; }
    }

    public String create(String clientId, List<String> scopes, String state, String username) {
        return create(clientId,scopes,state,username,null,null,null);
    }

    public String create(String clientId, List<String> scopes, String state, String username,
                         Long browserId, String sessionId, Long subjectId) {
        return tickets.issue(CONSENT,new Entry(clientId,scopes,state,username,Instant.now(),browserId,sessionId,subjectId));
    }

    boolean takeBinding(jakarta.servlet.http.HttpServletRequest request, String state, String subject, String client) {
        return tickets.takeBinding(request,state,subject,client);
    }

    public Entry get(String token) {
        return tickets.read(CONSENT,token,Entry.class,false);
    }

    /** Only a matching submission can consume the ticket. The database chooses a single winner. */
    public Entry consume(String token, String clientId, String state) {
        if (clientId == null || state == null) return null;
        return tickets.consumeIf(CONSENT,token,Entry.class,
                entry -> clientId.equals(entry.clientId()) && state.equals(entry.state()));
    }

    public Entry consume(String token) {
        return tickets.read(CONSENT,token,Entry.class,true);
    }
}
