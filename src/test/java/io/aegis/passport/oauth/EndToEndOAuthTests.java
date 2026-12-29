package io.aegis.passport.oauth;

import io.aegis.passport.client.OAuthClientRepository;
import io.aegis.passport.client.entity.OAuthClient;
import io.aegis.passport.rbac.RoleRepository;
import io.aegis.passport.user.UserRepository;
import io.aegis.passport.user.entity.User;
import jakarta.servlet.http.Cookie;
import java.net.URI;
import java.net.URLDecoder;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.spec.X509EncodedKeySpec;
import java.util.*;
import java.util.regex.Pattern;
import javax.crypto.Cipher;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Execution;
import org.junit.jupiter.api.parallel.ExecutionMode;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;
import org.springframework.web.util.HtmlUtils;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/** In-process only. All principals and tokens come from real login and consent requests. */
@SpringBootTest(properties = {
    "spring.datasource.url=jdbc:h2:mem:oauth-end-to-end;MODE=MySQL;DB_CLOSE_DELAY=-1",
    "spring.flyway.enabled=false", "spring.jpa.hibernate.ddl-auto=create-drop",
    "passport.bootstrap-admin.username=oauth-fixture-admin",
    "passport.bootstrap-admin.password=Only-for-fixtures-17!",
    "passport.jwt.secret=isolated-oauth-end-to-end-only-not-a-deployment-secret",
    "passport.issuer=https://issuer.example.test",
    "passport.frontend-url=https://issuer.example.test",
    "passport.passkeys.origin=https://issuer.example.test",
    "passport.consent.base-url=https://consent.example.test",
    "passport.cors-allowed-origins=https://issuer.example.test,https://consent.example.test",
    "passport.upload.dir=build/oauth-test-uploads",
    "passport.cache.provider=memory",
    "logging.level.io.aegis.passport=WARN"
})
@ActiveProfiles("local")
@Execution(ExecutionMode.SAME_THREAD)
class EndToEndOAuthTests {
    private static final String ISSUER = "https://issuer.example.test";
    private static final String CONSENT = "https://consent.example.test";
    private static final String CALLBACK = "https://client.example.test/return";
    private static final String ADMIN = "oauth-fixture-admin";
    private static final String PASSWORD = "Only-for-fixtures-17!";
    private static final String COOKIE = "__Host-passport-token";
    private static final List<String> SCOPES = List.of("openid", "profile", "email");
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final SecureRandom RANDOM = new SecureRandom();

    @Autowired WebApplicationContext context;
    @Autowired PasswordEncoder passwords;
    @Autowired UserRepository users;
    @Autowired RoleRepository roles;
    @Autowired OAuthClientRepository clients;
    @Autowired JwtDecoder jwtDecoder;
    @Autowired org.springframework.jdbc.core.JdbcTemplate database;
    private MockMvc mvc;
    private String clientId, clientSecret, member;
    private Long memberId;

    private record Browser(Cookie cookie, MockHttpSession session) {}
    private record Tokens(String access, String refresh) {}

    @BeforeEach
    void fixtures() {
        mvc = MockMvcBuilders.webAppContextSetup(context)
                .defaultRequest(get(ISSUER + "/").secure(true).with(request -> {
                    request.setServerPort(443);
                    return request;
                })).apply(springSecurity()).build();
        var tag = UUID.randomUUID().toString().substring(0, 10);
        member = "oauth-" + tag;
        clientId = "oauth-client-" + tag;
        clientSecret = randomValue();
        memberId = users.saveAndFlush(User.builder().username(member).nickname("Fixture Member")
                .email(member + "@example.test").emailVerified(true).enabled(true)
                .primaryRole("member").roles(new HashSet<>(Set.of(roles.findByCode("member").orElseThrow())))
                .password(passwords.encode(PASSWORD)).build()).getId();
        clients.saveAndFlush(OAuthClient.builder().clientId(clientId).clientName("Fixture Client")
                .clientSecret(passwords.encode(clientSecret)).redirectUris(CALLBACK)
                .scopes(String.join(",", SCOPES)).grantTypes("authorization_code,refresh_token")
                .requireConsent(true).requirePkce(true).enabled(true).build());
    }

    private static String randomValue() {
        byte[] value = new byte[32];
        RANDOM.nextBytes(value);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(value);
    }

    private static JsonNode json(MvcResult result) {
        return JSON.readTree(result.getResponse().getContentAsByteArray());
    }

    private static String field(JsonNode node, String key) {
        String value = node.path(key).asString("");
        assertFalse(value.isBlank(), "missing response field " + key);
        return value;
    }

    private String passwordCiphertext() throws Exception {
        var key = json(mvc.perform(get(ISSUER + "/api/rsa/public-key"))
                .andExpect(status().isOk()).andReturn()).path("data");
        byte[] der = Base64.getDecoder().decode(field(key, "publicKey"));
        var transport = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        transport.init(Cipher.ENCRYPT_MODE, KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der)));
        return Base64.getEncoder().encodeToString(transport.doFinal(PASSWORD.getBytes(UTF_8)));
    }

    private MockHttpServletRequestBuilder loginRequest(String username) throws Exception {
        return post(ISSUER + "/api/auth/login").secure(true).header("Origin", ISSUER)
                .header("X-Device-ID", UUID.randomUUID().toString()).contentType("application/json")
                .content(JSON.writeValueAsBytes(Map.of("username", username, "password", passwordCiphertext())));
    }

    private Browser login(String username) throws Exception {
        var result = mvc.perform(loginRequest(username)).andExpect(status().isOk())
                .andExpect(jsonPath("$.data.username").value(username))
                .andExpect(cookie().secure(COOKIE, true)).andExpect(cookie().httpOnly(COOKIE, true)).andReturn();
        var cookie = result.getResponse().getCookie(COOKIE);
        assertNotNull(cookie);
        assertTrue(cookie.getValue().equals(field(json(result).path("data"), "token")), "login cookie mismatch");
        var session = (MockHttpSession) result.getRequest().getSession(false);
        assertNotNull(session);
        var browser = new Browser(cookie, session);
        mvc.perform(as(browser, get(ISSUER + "/api/user/profile"))).andExpect(status().isOk())
                .andExpect(jsonPath("$.data.username").value(username));
        return browser;
    }

    private static MockHttpServletRequestBuilder as(Browser browser, MockHttpServletRequestBuilder request) {
        return request.secure(true).session(browser.session()).cookie(browser.cookie());
    }

    private static URI redirect(MvcResult result, String path) {
        var location = result.getResponse().getRedirectedUrl();
        assertNotNull(location, "missing redirect to " + path);
        var target = URI.create(ISSUER).resolve(location);
        assertEquals(path, target.getPath());
        return target;
    }

    private static String parameter(URI url, String name) {
        for (var pair : url.getRawQuery().split("&")) {
            var field = pair.split("=", 2);
            if (field[0].equals(name) && field.length == 2 && !field[1].isBlank())
                return URLDecoder.decode(field[1], UTF_8);
        }
        return fail("missing URL parameter " + name);
    }

    private JsonNode info(URI page, String endpoint) throws Exception {
        return info(page, endpoint, member);
    }

    private JsonNode info(URI page, String endpoint, String expectedUser) throws Exception {
        assertEquals(URI.create(CONSENT).getHost(), page.getHost());
        var request = get(ISSUER + endpoint).header("Origin", CONSENT).queryParam("token", parameter(page, "token"));
        var result = mvc.perform(request).andExpect(status().isOk())
                .andExpect(jsonPath("$.data.clientId").value(clientId))
                .andExpect(jsonPath("$.data.currentUser.username").value(expectedUser)).andReturn();
        return json(result).path("data");
    }

    private MockHttpServletRequestBuilder tokenRequest(String grantType) {
        return post(ISSUER + "/oauth2/token").secure(true).with(httpBasic(clientId, clientSecret))
                .contentType("application/x-www-form-urlencoded").param("grant_type", grantType);
    }

    private Tokens authorize(Browser browser) throws Exception {
        return authorize(browser,false);
    }

    private Tokens authorize(Browser browser, boolean newProcess) throws Exception {
        return authorize(browser, newProcess, member);
    }

    private Tokens authorize(Browser browser, boolean newProcess, String browserUsername) throws Exception {
        String verifier = randomValue(), state = randomValue(), nonce = randomValue();
        String challenge = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(UTF_8)));
        var initial = mvc.perform(as(browser, get(ISSUER + "/oauth2/authorize")).accept("text/html")
                .queryParam("client_id", clientId).queryParam("redirect_uri", CALLBACK)
                .queryParam("response_type", "code").queryParam("scope", String.join(" ", SCOPES))
                .queryParam("state", state).queryParam("nonce", nonce)
                .queryParam("code_challenge", challenge).queryParam("code_challenge_method", "S256"))
                .andExpect(status().is3xxRedirection()).andReturn();
        var confirmPage = redirect(initial, "/oauth2/account-confirm");
        var confirm = info(confirmPage, "/api/account-confirm/info", browserUsername);
        URI confirmUrl = URI.create(field(confirm, "authorizeUrl"));
        assertEquals(ISSUER + "/oauth2/authorize", confirmUrl.toString().split("\\?", 2)[0]);
        var confirmationRequest = as(browser, get(confirmUrl)).accept("text/html")
                .queryParam("aegis_account_confirmed", "1")
                .queryParam("aegis_confirm_token", parameter(confirmPage, "token"));
        if (!browserUsername.equals(member)) {
            var switched = mvc.perform(as(browser, post(ISSUER + "/api/oauth/temp-login"))
                    .header("Origin", CONSENT).contentType("application/json")
                    .content(JSON.writeValueAsBytes(Map.of("clientId", clientId, "username", member,
                            "passwordEncrypted", passwordCiphertext()))))
                    .andExpect(status().isOk()).andExpect(jsonPath("$.data.username").value(member)).andReturn();
            var tempToken = field(json(switched).path("data"), "tempToken");
            mvc.perform(get(ISSUER + "/api/account-confirm/info").header("Origin", CONSENT)
                    .queryParam("token", parameter(confirmPage, "token")).queryParam("tempToken", tempToken))
                    .andExpect(status().isOk()).andExpect(jsonPath("$.data.currentUser.username").value(member));
            confirmationRequest.queryParam("aegis_temp_token", tempToken);
        }
        var confirmed = mvc.perform(confirmationRequest)
                .andExpect(status().is3xxRedirection()).andReturn();
        var handoff = redirect(confirmed, "/oauth2/consent-redirect");
        var handoffRequest = newProcess ? get(handoff).secure(true).cookie(browser.cookie()).with(req -> {
            req.setRequestedSessionId(browser.session().getId());
            req.setRequestedSessionIdFromCookie(true);
            return req;
        }) : as(browser, get(handoff));
        var redirected = mvc.perform(handoffRequest).andExpect(status().is3xxRedirection()).andReturn();
        var consentPage = redirect(redirected, "/oauth2/consent");
        var consent = info(consentPage, "/api/consent/info");
        assertEquals(ISSUER + "/oauth2/authorize", field(consent, "authorizeUrl"));
        var approved = new HashSet<String>();
        for (var scope : consent.path("scope")) approved.add(scope.asString());
        assertEquals(Set.copyOf(SCOPES), approved);
        var submission = post(field(consent, "authorizeUrl")).secure(true).cookie(browser.cookie());
        if (!newProcess) submission.session(browser.session());
        var posted = mvc.perform(submission.header("Origin", CONSENT)
                .contentType("application/x-www-form-urlencoded").accept("text/html")
                .param("client_id", clientId).param("state", field(consent, "state"))
                .param("token", parameter(consentPage, "token")).param("scope", approved.toArray(String[]::new)))
                .andExpect(status().isOk()).andExpect(header().string("Cache-Control", "no-store")).andReturn();

        // The consent page returns a no-store document with a navigation link.
        var link = Pattern.compile("id=\"oauth-continue\" href=\"([^\"]+)\"")
                .matcher(posted.getResponse().getContentAsString(UTF_8));
        assertTrue(link.find(), "consent did not return a navigation link");
        var callback = URI.create(HtmlUtils.htmlUnescape(link.group(1)));
        assertEquals(CALLBACK, callback.toString().split("\\?", 2)[0]);
        assertEquals(state, parameter(callback, "state"));
        var exchanged = mvc.perform(tokenRequest("authorization_code").param("code", parameter(callback, "code"))
                .param("redirect_uri", CALLBACK).param("code_verifier", verifier))
                .andExpect(status().isOk()).andReturn();
        var body = json(exchanged);
        var id = jwtDecoder.decode(field(body, "id_token"));
        assertEquals(ISSUER, id.getIssuer().toString());
        assertEquals(List.of(clientId), id.getAudience());
        assertEquals(memberId.toString(), id.getSubject());
        assertEquals(nonce, id.getClaimAsString("nonce"));
        assertEquals(member, id.getClaimAsString("preferred_username"));
        assertTrue(id.getClaimAsStringList("groups").contains("member"));
        return activeTokens(body);
    }

    private Tokens activeTokens(JsonNode body) throws Exception {
        assertTrue(field(body, "token_type").equalsIgnoreCase("Bearer"));
        assertTrue(body.path("expires_in").asInt() > 0);
        assertEquals(Set.copyOf(SCOPES), Set.of(field(body, "scope").split(" ")));
        var tokens = new Tokens(field(body, "access_token"), field(body, "refresh_token"));
        mvc.perform(get(ISSUER + "/userinfo").header("Authorization", "Bearer " + tokens.access()))
                .andExpect(status().isOk()).andExpect(jsonPath("$.sub").value(memberId.toString()))
                .andExpect(jsonPath("$.preferred_username").value(member))
                .andExpect(jsonPath("$.email").value(member + "@example.test"))
                .andExpect(jsonPath("$.email_verified").value(true));
        return tokens;
    }

    private Tokens refresh(Tokens old) throws Exception {
        var response = mvc.perform(tokenRequest("refresh_token").param("refresh_token", old.refresh()))
                .andExpect(status().isOk()).andReturn();
        var current = activeTokens(json(response));
        assertFalse(current.refresh().equals(old.refresh()), "the refresh token should rotate");
        return current;
    }

    private void revoked(Browser browser, Tokens tokens) throws Exception {
        mvc.perform(get(ISSUER + "/api/user/profile").header("Authorization", "Bearer " + browser.cookie().getValue()))
                .andExpect(status().isUnauthorized());
        mvc.perform(get(ISSUER + "/userinfo").header("Authorization", "Bearer " + tokens.access()))
                .andExpect(status().isUnauthorized());
        mvc.perform(tokenRequest("refresh_token").param("refresh_token", tokens.refresh()))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("invalid_grant"));
    }

    private void setEnabled(Browser admin, boolean enabled) throws Exception {
        mvc.perform(as(admin, post(ISSUER + "/api/user/admin/users/batch/enable"))
                .contentType("application/json").content(JSON.writeValueAsBytes(
                        Map.of("userIds", List.of(memberId), "enabled", enabled))))
                .andExpect(status().isOk()).andExpect(jsonPath("$.data").value(1));
    }

    @Test void passwordConsentRefreshAndDeviceLogout() throws Exception {
        var browser = login(member);
        var tokens = refresh(authorize(browser));
        mvc.perform(as(browser, post(ISSUER + "/api/auth/logout")))
                .andExpect(status().isOk()).andExpect(cookie().maxAge(COOKIE, 0));
        assertTrue(browser.session().isInvalid());
        revoked(browser, tokens);
    }

    @Test void consentContinuesWithTheOriginalBrowserCookieAfterServletSessionLoss() throws Exception {
        refresh(authorize(login(member),true));
    }

    @Test void switchedSubjectSurvivesSessionLossWithoutChangingTheBrowserAccount() throws Exception {
        var browser = login(ADMIN);
        var tokens = refresh(authorize(browser, true, ADMIN));
        mvc.perform(as(browser, get(ISSUER + "/api/user/profile"))).andExpect(status().isOk())
                .andExpect(jsonPath("$.data.username").value(ADMIN));
        mvc.perform(as(browser, post(ISSUER + "/api/auth/logout"))).andExpect(status().isOk());
        revoked(browser, tokens);
    }

    @Test void spentRefreshTokenRevokesOnlyItsOwnFamilyAndIsAudited() throws Exception {
        var browser = login(member);
        var original = authorize(browser);
        var rotated = refresh(original);
        mvc.perform(tokenRequest("refresh_token").param("refresh_token", original.refresh()))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("invalid_grant"));
        mvc.perform(tokenRequest("refresh_token").param("refresh_token", rotated.refresh()))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("invalid_grant"));
        mvc.perform(get(ISSUER + "/userinfo").header("Authorization", "Bearer " + rotated.access()))
                .andExpect(status().isUnauthorized());
        mvc.perform(as(browser, get(ISSUER + "/api/user/profile"))).andExpect(status().isOk());
        assertEquals(List.of("PENDING_CONSENT","CODE_ISSUED","TOKEN_ISSUED","REFRESH_ROTATED","REPLAY_REVOKED"),
                database.queryForList("SELECT action_name FROM oauth_grant_event WHERE user_id=? ORDER BY event_id",
                        String.class, memberId));
    }

    @Test void authorizationServerRevocationSurvivesAStoredTokenReload() throws Exception {
        var issued = authorize(login(member));
        mvc.perform(post(ISSUER + "/oauth2/revoke").secure(true).with(httpBasic(clientId, clientSecret))
                .contentType("application/x-www-form-urlencoded")
                .param("token", issued.refresh()).param("token_type_hint", "refresh_token"))
                .andExpect(status().isOk());
        mvc.perform(tokenRequest("refresh_token").param("refresh_token", issued.refresh()))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("invalid_grant"));
        assertTrue(database.queryForList("SELECT action_name FROM oauth_grant_event WHERE user_id=?",
                String.class, memberId).contains("TOKEN_INVALIDATED"));
    }

    @Test void platformLogoutKeepsOnlyTheAdministratorSession() throws Exception {
        var browser = login(member);
        var tokens = authorize(browser);
        var admin = login(ADMIN);
        mvc.perform(as(admin, post(ISSUER + "/api/verification/password")).header("Origin", ISSUER)
                .contentType("application/json")
                .content(JSON.writeValueAsBytes(Map.of("passwordEncrypted", passwordCiphertext()))))
                .andExpect(status().isOk());
        mvc.perform(as(admin, post(ISSUER + "/api/config/admin/security/global-logout"))
                .contentType("application/json").content(JSON.writeValueAsBytes(
                        Map.of("passwordEncrypted", passwordCiphertext(), "revokeOAuthSessions", true))))
                .andExpect(status().isOk());
        revoked(browser, tokens);
        mvc.perform(as(admin, get(ISSUER + "/api/user/profile"))).andExpect(status().isOk());
    }

    @Test void disablingAndRestoringRequiresFreshLoginAndConsent() throws Exception {
        var browser = login(member);
        var tokens = refresh(authorize(browser));
        var admin = login(ADMIN);
        mvc.perform(as(admin, post(ISSUER + "/api/verification/password")).header("Origin", ISSUER)
                .contentType("application/json")
                .content(JSON.writeValueAsBytes(Map.of("passwordEncrypted", passwordCiphertext()))))
                .andExpect(status().isOk());
        setEnabled(admin, false);
        revoked(browser, tokens);
        mvc.perform(loginRequest(member)).andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("ACCOUNT_DISABLED"));
        setEnabled(admin, true);
        revoked(browser, tokens);
        refresh(authorize(login(member)));
    }
}
