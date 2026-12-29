package io.aegis.passport.oauth;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;
import io.aegis.passport.security.PassportUserPrincipal;
import io.aegis.passport.session.SessionService;
import io.aegis.passport.user.entity.User;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

class OAuthFlowTicketTests {
    private static final String CLIENT = "fixture-client", STATE = "fixture-state", DEVICE = "fixture-device",
            OWNER = "fixture-owner", SUBJECT = "fixture-switched-member", URL = "https://issuer.invalid/authorize";

    private static PassportUserPrincipal switched() {
        return new PassportUserPrincipal(User.builder().id(84L).username(SUBJECT).password("fixture-digest").build(),
                List.of(),List.of());
    }

    @Test void onlyTheOriginallyVerifiedAccountCanCompleteASwitch() {
        var f = new OAuthTicketFixture();
        var token = f.switches.create(CLIENT,switched());
        var entry = f.switches.consume(token);
        var user = User.builder().id(84L).username(SUBJECT).password("fixture-digest").build();
        assertTrue(f.switches.matches(entry,user));
        user.setId(93L);
        assertFalse(f.switches.matches(entry,user));
        user.setId(84L);
        user.setAccessVersion(1L);
        assertFalse(f.switches.matches(entry,user));
        user.setAccessVersion(0L);
        user.setPassword("different-digest");
        assertFalse(f.switches.matches(entry,user));
    }

    @AfterEach void reset() { SecurityContextHolder.clearContext(); }

    private static void authenticate(long uid, String username) {
        var principal = new PassportUserPrincipal(User.builder().id(uid).username(username).build(),List.of(),List.of());
        SecurityContextHolder.getContext().setAuthentication(UsernamePasswordAuthenticationToken.authenticated(
                principal,null,principal.getAuthorities()));
    }

    private static String bind(OAuthTicketFixture f, String state) {
        var request = new MockHttpServletRequest();
        request.setAttribute(SessionService.SESSION_ATTRIBUTE,DEVICE);
        OAuthFlowTickets.prepare(request,OWNER,83L,SUBJECT,CLIENT);
        f.tickets.bind(request,state,SUBJECT,CLIENT);
        return request.getSession().getId();
    }

    private static MockHttpServletRequest resume(String servletId) {
        var request = new MockHttpServletRequest();
        request.setAttribute(SessionService.SESSION_ATTRIBUTE,DEVICE);
        request.setRequestedSessionId(servletId);
        request.setRequestedSessionIdFromCookie(true);
        return request;
    }

    @Test void handoffRequiresSameBrowserAndIdentityOnceEvenAfterRestart() {
        var f = new OAuthTicketFixture();
        var servletId = bind(f,STATE);
        var request = resume(servletId);
        assertFalse(f.tickets.takeBinding(request,STATE,SUBJECT,CLIENT));
        authenticate(84L,OWNER);
        assertFalse(f.tickets.takeBinding(request,STATE,SUBJECT,CLIENT));
        authenticate(83L,"other");
        assertFalse(f.tickets.takeBinding(request,STATE,SUBJECT,CLIENT));
        authenticate(83L,OWNER);
        assertFalse(f.tickets.takeBinding(resume("another"),STATE,SUBJECT,CLIENT));
        request.setRequestedSessionIdFromCookie(false);
        assertFalse(f.tickets.takeBinding(request,STATE,SUBJECT,CLIENT));
        request.setRequestedSessionIdFromCookie(true);
        request.setAttribute(SessionService.SESSION_ATTRIBUTE,"other-device");
        assertFalse(f.tickets.takeBinding(request,STATE,SUBJECT,CLIENT));
        request.setAttribute(SessionService.SESSION_ATTRIBUTE,DEVICE);
        assertFalse(f.tickets.takeBinding(request,"other",SUBJECT,CLIENT));
        assertFalse(f.tickets.takeBinding(request,STATE,"other",CLIENT));
        assertFalse(f.tickets.takeBinding(request,STATE,SUBJECT,"other"));
        assertTrue(f.tickets.takeBinding(request,STATE,SUBJECT,CLIENT));
        assertFalse(f.tickets.takeBinding(request,STATE,SUBJECT,CLIENT));
    }

    @Test void expiryAndPruningNeverDeleteValidTickets() {
        var f = new OAuthTicketFixture();
        String confirm = f.confirmations.create(CLIENT,OWNER,URL);
        String consent = f.consents.create(CLIENT,List.of("openid"),STATE,SUBJECT,83L,DEVICE,84L);
        String token = f.switches.create(CLIENT,switched());
        var request = resume(bind(f,STATE));
        authenticate(83L,OWNER);
        assertEquals(4,f.db().update("UPDATE oauth_flow_ticket SET expires_ms=1"));
        String active = f.confirmations.create(CLIENT,OWNER,URL);
        assertNull(f.confirmations.get(confirm));
        assertNull(f.consents.consume(consent));
        assertNull(f.switches.consume(token));
        assertFalse(f.tickets.takeBinding(request,STATE,SUBJECT,CLIENT));
        f.tickets.prune();
        assertEquals(1,f.db().queryForObject("SELECT COUNT(*) FROM oauth_flow_ticket",Integer.class));
        assertNotNull(f.confirmations.consume(active));
    }

    @Test void opaqueValuesCannotBeUsedForAnotherPurpose() {
        var f = new OAuthTicketFixture();
        String token = f.switches.create(CLIENT,switched());
        assertNull(f.confirmations.consume(token));
        assertNull(f.consents.consume(token));
        assertNull(f.switches.consume(null));
        assertNull(f.switches.consume("invalid"));
        assertEquals(SUBJECT,f.switches.get(token).username());
        assertEquals(SUBJECT,f.switches.consume(token).username());
        assertNull(f.switches.consume(token));
    }

    @Test void oneSwitchAndOneHandoffUnderContention() throws Exception {
        var f = new OAuthTicketFixture();
        String token = f.switches.create(CLIENT,switched());
        String servletId = bind(f,STATE);
        try (var pool = Executors.newFixedThreadPool(8)) {
            var barrier = new CyclicBarrier(8);
            var attempts = new java.util.ArrayList<java.util.concurrent.Future<List<Boolean>>>();
            for (int i=0;i<8;i++) {
                attempts.add(pool.submit(() -> {
                    authenticate(83L,OWNER);
                    try {
                        barrier.await(10,TimeUnit.SECONDS);
                        return List.of(f.switches.consume(token)!=null,
                                f.tickets.takeBinding(resume(servletId),STATE,SUBJECT,CLIENT));
                    } finally {
                        SecurityContextHolder.clearContext();
                    }
                }));
            }
            int switched = 0, handoffs = 0;
            for (var attempt : attempts) {
                var result = attempt.get(20,TimeUnit.SECONDS);
                if (result.get(0)) switched++;
                if (result.get(1)) handoffs++;
            }
            assertEquals(1,switched);
            assertEquals(1,handoffs);
        }
    }

    @Test void databaseContainsNoPlaintextAndCiphertextIsBoundToItsRow() {
        var f = new OAuthTicketFixture();
        var first = f.confirmations.create(CLIENT,OWNER,URL);
        var second = f.confirmations.create(CLIENT,SUBJECT,URL);
        var payloads = f.db().queryForList("SELECT payload FROM oauth_flow_ticket",byte[].class);
        for (var payload : payloads) {
            for (String text : List.of(first,second,CLIENT,OWNER,SUBJECT,URL)) {
                assertFalse(new String(payload,UTF_8).contains(text));
            }
        }
        assertEquals(0,f.db().queryForObject("SELECT COUNT(*) FROM oauth_flow_ticket WHERE lookup_tag IN (?,?)",
                Integer.class,first,second));
        // Changing only the authenticated expiry cannot revive or lengthen a ticket.
        f.db().update("UPDATE oauth_flow_ticket SET expires_ms=expires_ms+1000");
        assertThrows(IllegalStateException.class,()->f.confirmations.consume(first));
    }

    public static final class RestartStage {
        public static void main(String[] args) throws Exception {
            var f = new OAuthTicketFixture(args[0],args[1].equals("issue"));
            var browser = Path.of(args[2],"synthetic-browser.txt");
            if (args[1].equals("issue")) {
                Files.write(browser,List.of(f.confirmations.create(CLIENT,OWNER,URL),
                        f.consents.create(CLIENT,List.of("openid"),STATE,SUBJECT,83L,DEVICE,84L),
                        f.switches.create(CLIENT,switched()),bind(f,STATE)));
                return;
            }
            var tokens = Files.readAllLines(browser);
            authenticate(83L,OWNER);
            if (args[1].equals("consume")) {
                assertEquals(OWNER,f.confirmations.get(tokens.get(0)).username());
                assertEquals(URL,f.confirmations.consume(tokens.get(0)).authorizeUrl());
                assertEquals(DEVICE,f.consents.consume(tokens.get(1)).sessionId());
                assertEquals(SUBJECT,f.switches.consume(tokens.get(2)).username());
                assertTrue(f.tickets.takeBinding(resume(tokens.get(3)),STATE,SUBJECT,CLIENT));
            } else {
                assertNull(f.confirmations.consume(tokens.get(0)));
                assertNull(f.consents.consume(tokens.get(1)));
                assertNull(f.switches.consume(tokens.get(2)));
                assertFalse(f.tickets.takeBinding(resume(tokens.get(3)),STATE,SUBJECT,CLIENT));
            }
        }
    }

    @Test void ticketsSurviveRestartAndAreConsumedExactlyOnce(@TempDir Path temp) throws Exception {
        String url = "jdbc:h2:file:" + temp.resolve("tickets").toAbsolutePath().toString().replace('\\','/') + ";MODE=MySQL";
        OAuthGrantStoreTests.runStages(temp,url,RestartStage.class,List.of("issue","consume","recheck"));
    }
}
