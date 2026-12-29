package io.aegis.passport.oauth;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;
import io.aegis.passport.security.PassportUserPrincipal;
import io.aegis.passport.session.SessionService;
import io.aegis.passport.user.UserRepository;
import io.aegis.passport.user.entity.User;
import java.io.File;
import java.lang.reflect.Proxy;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Principal;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.jdbc.datasource.init.ResourceDatabasePopulator;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.oauth2.core.*;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.server.authorization.*;
import org.springframework.security.oauth2.server.authorization.client.*;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

/** H2 exercises the same SQL migration and row locks as the production store. */
class OAuthGrantStoreTests {
    private static final String KEY = Base64.getEncoder().encodeToString("local-unique-grant-fixture-key-1".getBytes(UTF_8));
    private static final String DEVICE = "synthetic-browser-session-A";
    private static final String MEMBER = "synthetic-member";
    private static final String CODE = "synthetic-authorization-code";
    private static final String REFRESH = "synthetic-refresh-token";
    private static final String ACCESS = "synthetic-access-token";
    private static final Instant AUTH_TIME = Instant.parse("2025-02-03T04:05:06Z");
    private static final OAuth2TokenType CODE_TYPE = new OAuth2TokenType("code");

    private static final class Fixture {
        final JdbcTemplate db;
        final TransactionTemplate tx;
        final OAuthGrantStore store;
        final User member = User.builder().id(72L).username(MEMBER).password("synthetic-password-digest").build();
        final RegisteredClient client = RegisteredClient.withId("21").clientId("synthetic-client").scope("openid")
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                .redirectUri("https://client.example.test/callback").build();
        final InMemoryRegisteredClientRepository clients = new InMemoryRegisteredClientRepository(client);

        Fixture() {
            this("jdbc:h2:mem:" + UUID.randomUUID() + ";MODE=MySQL;DB_CLOSE_DELAY=-1", true);
        }

        Fixture(String url, boolean init) {
            var ds = new DriverManagerDataSource(url,"sa","");
            db = new JdbcTemplate(ds);
            tx = new TransactionTemplate(new DataSourceTransactionManager(ds));
            if (init) {
                new ResourceDatabasePopulator(new ClassPathResource(
                        "db/migration/V22__durable_oauth_authorizations.sql")).execute(ds);
                db.execute("CREATE TABLE auth_sessions(id VARCHAR(64) PRIMARY KEY,revoked_at TIMESTAMP,expires_at TIMESTAMP)");
                for (String device : List.of(DEVICE, DEVICE + "-second")) {
                    db.update("INSERT INTO auth_sessions VALUES (?,NULL,?)",device,
                            java.sql.Timestamp.from(Instant.now().plusSeconds(3600)));
                }
            }
            var users = (UserRepository) Proxy.newProxyInstance(UserRepository.class.getClassLoader(),
                    new Class<?>[]{UserRepository.class},(proxy, method, args) -> {
                        if (!method.getName().equals("findById")) throw new AssertionError(method.getName());
                        return member.getId().equals(args[0]) ? Optional.of(member) : Optional.empty();
                    });
            var protection = new GrantProtection(db, KEY);
            store = new OAuthGrantStore(db, new GrantCodec(protection, clients, users), protection,
                    new OAuthFlowTickets(db,protection));
        }

        OAuth2Authorization issue(String device, String code) {
            var principal = new PassportUserPrincipal(member,List.of("member"),List.of("profile:read"),AUTH_TIME);
            var request = OAuth2AuthorizationRequest.authorizationCode()
                    .authorizationUri("https://issuer.example.test/oauth2/authorize").clientId(client.getClientId())
                    .redirectUri("https://client.example.test/callback").scope("openid")
                    .state("synthetic-caller-state").additionalParameters(Map.of("nonce","synthetic-nonce")).build();
            var grant = OAuth2Authorization.withRegisteredClient(client).principalName(MEMBER)
                    .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE).authorizedScopes(Set.of("openid"))
                    .attribute(Principal.class.getName(), UsernamePasswordAuthenticationToken.authenticated(
                            principal,null,principal.getAuthorities()))
                    .attribute(OAuth2AuthorizationRequest.class.getName(),request)
                    .token(new OAuth2AuthorizationCode(code, Instant.now(), Instant.now().plusSeconds(300))).build();
            var browser = new MockHttpServletRequest();
            browser.setAttribute(SessionService.SESSION_ATTRIBUTE,device);
            RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(browser));
            try {
                save(grant);
            } finally {
                RequestContextHolder.resetRequestAttributes();
            }
            return grant;
        }

        void save(OAuth2Authorization grant) {
            tx.executeWithoutResult(status -> store.save(grant));
        }

        OAuth2Authorization exchange(OAuth2Authorization grant, String suffix) {
            var now = Instant.now();
            var builder = OAuth2Authorization.from(grant)
                    .accessToken(new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, ACCESS + suffix,
                            now, now.plusSeconds(300), Set.of("openid")))
                    .refreshToken(new OAuth2RefreshToken(REFRESH + suffix, now, now.plusSeconds(900)));
            if (grant.getAccessToken() == null) builder.invalidate(grant.getToken(OAuth2AuthorizationCode.class).getToken());
            return builder.build();
        }

        OAuth2Authorization loadCode() {
            return store.findByToken(CODE, CODE_TYPE);
        }

        OAuth2Authorization loadRefresh(String suffix) {
            return store.findByToken(REFRESH + suffix, OAuth2TokenType.REFRESH_TOKEN);
        }

        void loadTokens() {
            issue(DEVICE,CODE);
            save(exchange(loadCode(),""));
        }
    }

    @Test void onlyOneConcurrentExchangeAndRefreshCanCommit() throws Exception {
        var f = new Fixture();
        f.issue(DEVICE, CODE);
        String suffix = compete(f, null);
        assertNotNull(f.loadRefresh(suffix));
        String rotated = compete(f, suffix);
        assertNull(f.loadRefresh(suffix));
        assertNotNull(f.loadRefresh(rotated));
        assertEquals(1, f.db.queryForObject("SELECT COUNT(*) FROM oauth_grant_used", Integer.class));
        assertEquals(1, f.db.queryForObject("""
            SELECT COUNT(*) FROM oauth_grant_event WHERE action_name='REFRESH_ROTATED'
            """, Integer.class));
    }

    private String compete(Fixture f, String from) throws Exception {
        int count = 4;
        var barrier = new CyclicBarrier(count);
        var results = new ArrayList<Future<String>>();
        try (var pool = Executors.newFixedThreadPool(count)) {
            for (int i=0;i<count;i++) {
                String suffix = (from == null ? "initial-" : "rotated-") + i;
                results.add(pool.submit(() -> {
                    var grant = from == null ? f.loadCode() : f.loadRefresh(from);
                    var exchange = f.exchange(grant,suffix);
                    barrier.await(15,TimeUnit.SECONDS);
                    try {
                        f.save(exchange);
                        return suffix;
                    } catch (OAuth2AuthenticationException e) {
                        assertEquals(OAuth2ErrorCodes.INVALID_GRANT,e.getError().getErrorCode());
                        return null;
                    }
                }));
            }
            List<String> winners = new ArrayList<>();
            for (var result : results) {
                var suffix = result.get(25,TimeUnit.SECONDS);
                if (suffix != null) winners.add(suffix);
            }
            assertEquals(1, winners.size());
            return winners.getFirst();
        }
    }

    @Test void lateRefreshCannotResurrectARevokedGrant() {
        var f = new Fixture();
        f.loadTokens();
        var stale = f.exchange(f.loadRefresh(""),"-later");
        assertEquals(1, f.store.revokeBySession(DEVICE));
        assertThrows(OAuth2AuthenticationException.class, () -> f.save(stale));
        assertNull(f.loadRefresh("-later"));
        assertNull(f.store.findById(stale.getId()));
        assertEquals(0, f.db.queryForObject("SELECT COUNT(*) FROM oauth_grant_used", Integer.class));
    }

    @Test void revocationAndAuditRollBackTogether() {
        var f = new Fixture();
        f.loadTokens();
        f.tx.executeWithoutResult(status -> {
            assertEquals(1, f.store.revokeByPrincipal(MEMBER, 21L));
            status.setRollbackOnly();
        });
        assertNotNull(f.loadRefresh(""));
        assertEquals(0, f.db.queryForObject("""
            SELECT COUNT(*) FROM oauth_grant_event WHERE action_name='CONSENT_REVOKED'
            """, Integer.class));
        assertEquals(0,f.store.revokeByPrincipal(MEMBER,22L));
        assertEquals(0,f.store.revokeByPrincipal("another",null));
        assertEquals(1,f.store.revokeByPrincipal(MEMBER,21L));
        assertEquals(0,f.store.revokeByPrincipal(MEMBER,null));
        assertNull(f.loadRefresh(""));
    }

    @Test void deviceAndUserScopeIsStableAcrossLookups() {
        var f = new Fixture();
        f.loadTokens();
        var second = f.issue(DEVICE + "-second", CODE + "-second");
        assertEquals(1,f.store.revokeAllExceptSession(DEVICE));
        assertNull(f.store.findById(second.getId()));
        assertNotNull(f.loadRefresh(""));
        assertEquals(1,f.store.revokeByPrincipal(MEMBER,null));
        assertNull(f.loadRefresh(""));
    }

    @Test void cannotIssueWithARevokedBrowserSession() {
        var f = new Fixture();
        f.db.update("UPDATE auth_sessions SET revoked_at=CURRENT_TIMESTAMP WHERE id=?",DEVICE);
        assertThrows(OAuth2AuthenticationException.class,() -> f.issue(DEVICE,CODE));
        assertNull(f.loadCode());
    }

    @Test void failedCredentialAndVersionChecksRemoveGrant() {
        for (boolean password : List.of(true,false)) {
            var f = new Fixture();
            f.loadTokens();
            if (password) f.member.setPassword("fixture-changed");
            else f.member.setAccessVersion(f.member.getAccessVersion()+1);
            assertNull(f.loadRefresh(""));
            assertEquals(0,f.db.queryForObject("SELECT COUNT(*) FROM oauth_grant", Integer.class));
        }
    }

    @Test void authenticatedEnvelopeExcludesPasswordAndRejectsChangedCiphertext() {
        var f = new Fixture();
        f.loadTokens();
        var payload = f.db.queryForObject("SELECT payload FROM oauth_grant", byte[].class);
        assertNotNull(payload);
        for (String value : List.of(DEVICE, MEMBER, CODE, REFRESH, ACCESS, f.member.getPassword())) {
            assertFalse(new String(payload, UTF_8).contains(value));
            for (var row : f.db.queryForList("SELECT * FROM oauth_grant_event")) assertFalse(row.toString().contains(value));
        }
        payload[payload.length-1] ^= 1;
        f.db.update("UPDATE oauth_grant SET payload=?",payload);
        var e = assertThrows(IllegalStateException.class, () -> f.loadRefresh(""));
        assertEquals("Invalid OAuth grant envelope",e.getMessage());
    }

    @Test void incorrectDeploymentKeyFailsBeforeServingRequests() {
        var f = new Fixture();
        assertThrows(IllegalStateException.class,()->new GrantProtection(f.db,"invalid"));
        assertThrows(IllegalStateException.class,()->new GrantProtection(f.db,Base64.getEncoder().encodeToString(new byte[32])));
        assertDoesNotThrow(()->new GrantProtection(f.db,KEY));
    }

    @Test void cleanupRespectsDeadlinesAndCascadesSpentTokens() {
        var f = new Fixture();
        f.loadTokens();
        f.save(f.exchange(f.loadRefresh(""),"new"));
        f.store.cleanup();
        assertNotNull(f.loadRefresh("new"));
        f.db.update("UPDATE oauth_grant SET expires_ms=1");
        f.store.cleanup();
        assertEquals(0,f.db.queryForObject("SELECT COUNT(*) FROM oauth_grant",Integer.class));
        assertEquals(0,f.db.queryForObject("SELECT COUNT(*) FROM oauth_grant_used",Integer.class));
        assertEquals(3,f.db.queryForObject("SELECT COUNT(*) FROM oauth_grant_event",Integer.class));
    }

    /** Each stage exits completely before the next stage opens the same file database. */
    public static final class RestartStage {
        public static void main(String[] args) {
            var f = new Fixture(args[0],args[1].equals("issue"));
            switch (args[1]) {
                case "issue" -> f.issue(DEVICE,CODE);
                case "exchange" -> {
                    var auth = f.loadCode();
                    assertNotNull(auth);
                    assertEquals(MEMBER,auth.getPrincipalName());
                    var request = auth.<OAuth2AuthorizationRequest>getAttribute(OAuth2AuthorizationRequest.class.getName());
                    assertEquals("synthetic-nonce",request.getAdditionalParameters().get("nonce"));
                    var principal = auth.<UsernamePasswordAuthenticationToken>getAttribute(Principal.class.getName());
                    assertTrue(principal.getAuthorities().stream().anyMatch(a ->
                            a instanceof FactorGrantedAuthority factor && factor.getIssuedAt().equals(AUTH_TIME)));
                    f.save(f.exchange(auth,""));
                }
                case "rotate" -> {
                    assertTrue(f.loadCode().getToken(OAuth2AuthorizationCode.class).isInvalidated());
                    f.save(f.exchange(f.loadRefresh(""),"-rotated"));
                }
                case "revoke" -> {
                    assertNull(f.loadRefresh(""));
                    assertNotNull(f.loadRefresh("-rotated"));
                    assertEquals(1,f.store.revokeBySession(DEVICE));
                }
                case "verify" -> {
                    assertNull(f.loadRefresh("-rotated"));
                    assertNull(f.store.findByToken(ACCESS+"-rotated",null));
                    assertEquals(List.of("CODE_ISSUED","TOKEN_ISSUED","REFRESH_ROTATED","DEVICE_REVOKED"),
                            f.db.queryForList("SELECT action_name FROM oauth_grant_event ORDER BY event_id",String.class));
                }
                default -> throw new IllegalArgumentException();
            }
        }
    }

    @Test void authorizationCodeRefreshAndRevocationSurviveJvmExits(@TempDir Path temp) throws Exception {
        String url = "jdbc:h2:file:" + temp.resolve("grants").toAbsolutePath().toString().replace('\\','/') + ";MODE=MySQL";
        runStages(temp,url,RestartStage.class,List.of("issue","exchange","rotate","revoke","verify"));
    }

    static void runStages(Path temp, String url, Class<?> main, List<String> stages) throws Exception {
        String executable = System.getProperty("os.name").startsWith("Windows") ? "java.exe" : "java";
        var entries = new LinkedHashSet<String>();
        entries.add(System.getProperty("java.class.path"));
        for (var loader = main.getClassLoader(); loader!=null; loader=loader.getParent()) {
            if (loader instanceof URLClassLoader urls) {
                for (var path : urls.getURLs()) {
                    if ("file".equals(path.getProtocol())) entries.add(Path.of(path.toURI()).toString());
                }
            }
        }
        // An argument file also works when the Gradle worker classpath exceeds the Windows command-line limit.
        var classpath = temp.resolve("classpath.args");
        Files.writeString(classpath,"-cp \""+String.join(File.pathSeparator,entries).replace('\\','/')+"\"",UTF_8);
        for (String stage : stages) {
            var child = new ProcessBuilder(Path.of(System.getProperty("java.home"),"bin",executable).toString(),
                    "-Xmx96m", "@" + classpath, main.getName(),url,stage,temp.toString())
                    .redirectErrorStream(true).start();
            try {
                assertTrue(child.waitFor(35,TimeUnit.SECONDS),stage);
                assertEquals(0,child.exitValue(),stage + ": " + new String(child.getInputStream().readAllBytes(),UTF_8));
            } finally {
                if (child.isAlive()) child.destroyForcibly().waitFor();
            }
        }
    }
}
