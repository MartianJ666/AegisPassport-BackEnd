package io.aegis.passport.external;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.aegis.passport.email.EmailService;
import io.aegis.passport.rbac.RoleRepository;
import io.aegis.passport.security.IdentityNotices;
import io.aegis.passport.security.SessionProofs;
import io.aegis.passport.user.UserRepository;
import io.aegis.passport.user.entity.User;
import jakarta.servlet.http.Cookie;
import java.net.URI;
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import javax.crypto.Cipher;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.parallel.Execution;
import org.junit.jupiter.api.parallel.ExecutionMode;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jwt.JwtDecoders;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.context.WebApplicationContext;
import tools.jackson.databind.ObjectMapper;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.awaitility.Awaitility.await;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/** Full MVC and database journeys. Only external HTTP, discovery keys and SMTP are simulated. */
@SpringBootTest(properties = {
    "spring.datasource.url=jdbc:h2:mem:external-journey;MODE=MySQL;DB_CLOSE_DELAY=-1",
    "spring.flyway.enabled=false", "spring.jpa.hibernate.ddl-auto=create-drop",
    "passport.bootstrap-admin.username=external-fixture-admin",
    "passport.bootstrap-admin.password=Only-for-fixtures-17!",
    "passport.jwt.secret=isolated-external-end-to-end-only-not-a-deployment-secret",
    "passport.issuer=https://issuer.example.test", "passport.frontend-url=https://issuer.example.test",
    "passport.passkeys.origin=https://issuer.example.test", "passport.cors-allowed-origins=https://issuer.example.test",
    "passport.upload.dir=build/external-test-uploads", "passport.registration.self-service-enabled=true",
    "passport.step-up.enabled=true", "passport.cache.provider=memory", "passport.delivery.enabled=false",
    "logging.level.io.aegis.passport=WARN"
})
@ActiveProfiles("local")
@Execution(ExecutionMode.SAME_THREAD)
class ExternalIdentityJourneyTests {
    private static final String SITE = "https://issuer.example.test";
    private static final String IDENTITIES = "/api/external-identities";
    private static final String OIDC = IDENTITIES + "/oidc";
    private static final String CALLBACK = OIDC + "/callback";
    private static final String SETUP = "/api/external/setup";
    private static final String MERGE = SETUP + "/merge";
    private static final String CHANGE = "/api/user/change-password";
    private static final String PROVIDER = "https://provider.example.test";
    private static final String CLIENT = "local-fixture";
    private static final String PASSWORD = "Only-for-fixtures-17!";
    private static final String COOKIE = "__Host-passport-token";
    private static final ObjectMapper JSON = new ObjectMapper();
    private static KeyPair signingKey;

    @Autowired WebApplicationContext context;
    @Autowired PasswordEncoder passwords;
    @Autowired UserRepository users;
    @Autowired RoleRepository roles;
    @Autowired ExternalProviderAuthService providers;
    @Autowired ExternalIdentityRepository identities;
    @Autowired ExternalAuthTransactionRepository transactions;
    @Autowired JdbcTemplate db;
    @Autowired IdentityNotices notices;
    @Autowired PlatformTransactionManager txManager;
    @MockitoBean EmailService mail;
    private MockMvc mvc;
    private HttpClient original;
    private String subject, email, tag;
    private enum EmailClaim { VERIFIED, UNVERIFIED, MISSING_ADDRESS, MISSING_VERIFICATION }
    private EmailClaim emailClaim = EmailClaim.VERIFIED;
    private String nonce;
    private int exchanges;

    private record Browser(Cookie cookie, MockHttpSession session) {}
    private record Start(Cookie cookie, String state, String tx) {}

    @DynamicPropertySource
    static void testEnvelopeKey(DynamicPropertyRegistry registry) {
        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        registry.add("passport.third-party.config-envelope-key", () -> Base64.getEncoder().encodeToString(key));
    }

    @BeforeAll
    static void provisionFixture(@Autowired JdbcTemplate db,
                                 @Autowired ThirdPartyLoginConfigService config) throws Exception {
        var input = new ThirdPartyLoginConfigService.ProviderInput();
        input.setIssuer(PROVIDER);
        input.setClientId(CLIENT);
        input.setClientSecret("fixture-only");
        input.setEnabled(true);
        var request = new ThirdPartyLoginConfigService.SaveRequest();
        request.setOidc(input);
        var oidc = config.save(request).getOidc();
        assertTrue(oidc.isEnabled() && oidc.isReady() && oidc.isSecretConfigured());
        assertEquals(SITE + CALLBACK, oidc.getCallbackUrl());

        var generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        signingKey = generator.generateKeyPair();
        // Reproduce V9's ON DELETE CASCADE in this isolated, Hibernate-created H2 database.
        var constraint = db.queryForObject("""
            SELECT constraint_name FROM information_schema.key_column_usage
            WHERE table_schema='PUBLIC' AND table_name='AUTH_SESSIONS' AND column_name='USER_ID'
            """, String.class);
        assertTrue(constraint != null && constraint.matches("[A-Z0-9_]+"));
        db.execute("ALTER TABLE auth_sessions DROP CONSTRAINT " + constraint);
        db.execute("ALTER TABLE auth_sessions ADD CONSTRAINT fk_auth_sessions_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE");
    }

    @BeforeEach
    void fixtures() throws Exception {
        mvc = MockMvcBuilders.webAppContextSetup(context)
                .defaultRequest(get(SITE + "/").secure(true).with(request -> {
                    request.setServerPort(443);
                    return request;
                })).apply(springSecurity()).build();
        tag = UUID.randomUUID().toString().substring(0, 10);
        subject = "subject-" + tag;
        email = tag + "@example.test";
        when(mail.isEnabled()).thenReturn(true);
        when(mail.sendIdentityNotice(anyString(), anyString())).thenReturn(true);
        var http = mock(HttpClient.class);
        when(http.send(any(HttpRequest.class), any())).thenAnswer(call -> respond(call.getArgument(0)));
        original = (HttpClient) ReflectionTestUtils.getField(providers, "http");
        ReflectionTestUtils.setField(providers, "http", http);
    }

    @AfterEach
    void restoreClient() {
        if (original != null) ReflectionTestUtils.setField(providers, "http", original);
    }

    private static String parameter(URI uri, String name) {
        for (String pair : uri.getRawQuery().split("&")) {
            String[] values = pair.split("=", 2);
            if (values.length == 2 && name.equals(values[0]) && !values[1].isBlank())
                return URLDecoder.decode(values[1], UTF_8);
        }
        return fail("Missing " + name);
    }

    private String sign() throws Exception {
        Instant now = Instant.now();
        var claims = new JWTClaimsSet.Builder().issuer(PROVIDER).subject(subject).audience(CLIENT)
                .issueTime(Date.from(now)).expirationTime(Date.from(now.plusSeconds(120)))
                .claim("nonce", nonce).claim("name", "Local fixture");
        if (emailClaim != EmailClaim.MISSING_ADDRESS) claims.claim("email", email);
        if (emailClaim != EmailClaim.MISSING_VERIFICATION)
            claims.claim("email_verified", emailClaim != EmailClaim.UNVERIFIED);
        var jwt = new SignedJWT(new JWSHeader(JWSAlgorithm.RS256), claims.build());
        jwt.sign(new RSASSASigner(signingKey.getPrivate()));
        return jwt.serialize();
    }

    @SuppressWarnings("unchecked")
    private HttpResponse<String> respond(HttpRequest request) throws Exception {
        URI uri = request.uri();
        Map<String, ?> data;
        if (uri.toString().equals(PROVIDER + "/.well-known/openid-configuration")) {
            data = Map.of("issuer", PROVIDER, "authorization_endpoint", PROVIDER + "/authorize",
                    "token_endpoint", PROVIDER + "/token");
        } else if (uri.toString().equals(PROVIDER + "/token")) {
            assertEquals("POST", request.method());
            assertEquals("Basic " + Base64.getEncoder().encodeToString((CLIENT + ":fixture-only").getBytes(UTF_8)),
                    request.headers().firstValue("Authorization").orElseThrow());
            exchanges++;
            data = Map.of("id_token", sign());
        } else {
            return fail("Unexpected outbound request");
        }
        HttpResponse<String> response = mock(HttpResponse.class);
        when(response.statusCode()).thenReturn(200);
        when(response.body()).thenReturn(JSON.writeValueAsString(data));
        return response;
    }

    private static MockHttpServletRequestBuilder as(Browser b, MockHttpServletRequestBuilder request) {
        return request.secure(true).cookie(b.cookie()).session(b.session());
    }

    private static MockHttpServletRequestBuilder send(String path, Map<String, ?> body) {
        return post(SITE + path).secure(true).header("Origin", SITE)
                .contentType("application/json").content(JSON.writeValueAsBytes(body));
    }

    private String encrypt(String value) throws Exception {
        var response = mvc.perform(get(SITE + "/api/rsa/public-key")).andExpect(status().isOk()).andReturn();
        var key = JSON.readTree(response.getResponse().getContentAsByteArray()).path("data").path("publicKey").asString();
        var cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        cipher.init(Cipher.ENCRYPT_MODE, KeyFactory.getInstance("RSA").generatePublic(
                new X509EncodedKeySpec(Base64.getDecoder().decode(key))));
        return Base64.getEncoder().encodeToString(cipher.doFinal(value.getBytes(UTF_8)));
    }

    private Start start(Browser linking) throws Exception {
        MvcResult response;
        URI url;
        if (linking == null) {
            response = mvc.perform(get(SITE + OIDC + "/start")).andExpect(status().is3xxRedirection())
                    .andExpect(header().string("Cache-Control", "no-store")).andReturn();
            url = URI.create(Objects.requireNonNull(response.getResponse().getRedirectedUrl()));
        } else {
            response = mvc.perform(as(linking, send(OIDC + "/bind", Map.of("passwordEncrypted", encrypt(PASSWORD)))))
                    .andExpect(status().isOk()).andReturn();
            url = URI.create(JSON.readTree(response.getResponse().getContentAsByteArray()).path("data").path("url").asString());
        }
        assertEquals(PROVIDER + "/authorize", url.toString().split("\\?", 2)[0]);
        assertEquals(CLIENT, parameter(url, "client_id"));
        assertEquals("code", parameter(url, "response_type"));
        assertEquals("openid profile email", parameter(url, "scope"));
        String state = parameter(url, "state");
        String tx = state.split("\\.", 2)[0];
        Cookie cookie = response.getResponse().getCookie("external_auth_" + tx);
        assertNotNull(cookie);
        assertTrue(cookie.isHttpOnly() && cookie.getSecure());
        assertEquals("Lax", cookie.getAttribute("SameSite"));
        assertEquals(300, cookie.getMaxAge());
        assertEquals(CALLBACK, cookie.getPath());
        var stored = transactions.findById(tx).orElseThrow();
        assertEquals(linking == null ? "LOGIN" : "LINK", stored.getIntent());
        assertNull(stored.getConsumedAt());
        assertEquals("oidc", stored.getProvider());
        nonce = parameter(url, "nonce");
        assertEquals(stored.getNonce(), nonce);
        assertEquals(SITE + CALLBACK, parameter(url, "redirect_uri"));
        assertEquals("S256", parameter(url, "code_challenge_method"));
        var challenge = MessageDigest.getInstance("SHA-256").digest(stored.getPkceVerifier().getBytes(UTF_8));
        assertEquals(Base64.getUrlEncoder().withoutPadding().encodeToString(challenge), parameter(url, "code_challenge"));
        return new Start(cookie, state, tx);
    }

    private MvcResult complete(Start start, String target) throws Exception {
        var request = get(SITE + CALLBACK).secure(true).cookie(start.cookie())
                .queryParam("state", start.state()).queryParam("code", "synthetic-code");
        var decoder = NimbusJwtDecoder.withPublicKey((RSAPublicKey) signingKey.getPublic()).build();
        try (var localDiscovery = mockStatic(JwtDecoders.class)) {
            localDiscovery.when(() -> JwtDecoders.fromIssuerLocation(PROVIDER)).thenReturn(decoder);
            var response = mvc.perform(request).andExpect(status().is3xxRedirection())
                    .andExpect(header().string("Cache-Control", "no-store"))
                    .andExpect(cookie().maxAge(start.cookie().getName(), 0))
                    .andExpect(redirectedUrl(SITE + target)).andReturn();
            assertNotNull(transactions.findById(start.tx()).orElseThrow().getConsumedAt());
            return response;
        }
    }

    private Browser browser(MvcResult r) {
        var cookie = r.getResponse().getCookie(COOKIE);
        assertNotNull(cookie);
        assertTrue(cookie.isHttpOnly() && cookie.getSecure());
        assertEquals("/", cookie.getPath());
        MockHttpSession session = (MockHttpSession) r.getRequest().getSession(false);
        assertNotNull(session);
        return new Browser(cookie, session);
    }

    private User profile(Browser browser, boolean needsSetup) throws Exception {
        var response = mvc.perform(as(browser, get(SITE + "/api/user/profile")))
                .andExpect(status().isOk()).andExpect(jsonPath("$.data.needsSetup").value(needsSetup)).andReturn();
        String name = JSON.readTree(response.getResponse().getContentAsByteArray()).path("data").path("username").asString();
        return users.findByUsername(name).orElseThrow();
    }

    private Browser firstLogin() throws Exception {
        return browser(complete(start(null), "/auth/complete-external?external=complete"));
    }

    @Test
    void publicCatalogExposesOnlyTheConfiguredOidcProvider() throws Exception {
        mvc.perform(get(SITE + IDENTITIES + "/providers"))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.data.length()").value(1))
                .andExpect(jsonPath("$.data[0].key").value("oidc"))
                .andExpect(jsonPath("$.data[0].enabled").value(true))
                .andExpect(jsonPath("$.data[0].secret").doesNotExist());
        mvc.perform(get(SITE + IDENTITIES + "/unconfigured/start")).andExpect(status().isNotFound());
        assertEquals(0, exchanges);
    }

    @ParameterizedTest
    @EnumSource(EmailClaim.class)
    void firstLoginRestrictsTheTemporaryAccountUntilSetupAndSubsequentLoginReusesIt(EmailClaim claim) throws Exception {
        emailClaim = claim;
        var temp = firstLogin();
        User original = profile(temp, true);
        boolean trusted = claim == EmailClaim.VERIFIED;
        assertEquals(trusted ? email : null, original.getEmail());
        assertEquals(trusted, original.isEmailVerified());
        mvc.perform(as(temp, get(SITE + IDENTITIES))).andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("EXTERNAL_SETUP_REQUIRED"));
        String name = "new-" + tag;
        var result = mvc.perform(as(temp, send(SETUP, Map.of("username", name,
                        "email", email.toUpperCase(Locale.ROOT), "passwordEncrypted", encrypt(PASSWORD)))))
                .andExpect(status().isOk()).andReturn();
        User completed = profile(browser(result), false);
        assertEquals(name, completed.getUsername());
        assertEquals(email, completed.getEmail());
        assertEquals(trusted, completed.isEmailVerified());
        assertEquals(original.getId(), completed.getId());
        assertTrue(passwords.matches(PASSWORD, completed.getPassword()));
        var again = browser(complete(start(null), "/auth/login?external=complete"));
        assertEquals(original.getId(), profile(again, false).getId());
        assertEquals(1, identities.findByUserIdOrderByCreatedAtDesc(original.getId()).size());
        assertEquals(2, exchanges);
        verify(mail, never()).sendIdentityNotice(anyString(), anyString());
    }

    private User member(boolean trusted) {
        return users.saveAndFlush(User.builder().username("member-" + tag).nickname("Fixture Member")
                .email("trusted-" + tag + "@example.test").emailVerified(trusted).enabled(true)
                .primaryRole("member").roles(new HashSet<>(Set.of(roles.findByCode("member").orElseThrow())))
                .password(passwords.encode(PASSWORD)).build());
    }

    private Browser passwordLogin(User user, String password) throws Exception {
        var result = mvc.perform(send("/api/auth/login", Map.of("username", user.getUsername(),
                        "password", encrypt(password))).header("X-Device-ID", UUID.randomUUID().toString()))
                .andExpect(status().isOk()).andReturn();
        Browser browser = browser(result);
        assertEquals(user.getId(), profile(browser, false).getId());
        return browser;
    }

    private void stepUp(Browser browser) throws Exception {
        mvc.perform(as(browser, send("/api/verification/password", Map.of("passwordEncrypted", encrypt(PASSWORD)))))
                .andExpect(status().isOk());
    }

    private void notice(long uid, String kind, String state) {
        await().atMost(Duration.ofSeconds(8)).untilAsserted(() ->
                assertEquals(1, db.queryForObject("""
                    SELECT COUNT(*) FROM identity_notice WHERE user_id=? AND kind=? AND mail_state=? AND delivered=?
                    """, Integer.class, uid, kind, state, "SENT".equals(state))));
    }

    private int audited(String name, String action, String path) {
        return db.queryForObject("""
                SELECT COUNT(*) FROM audit_logs WHERE operator_name=? AND action=? AND request_path=? AND success=TRUE
                """, Integer.class, name, action, path);
    }

    private MockHttpServletRequestBuilder merge(Browser temp, User user, boolean confirm) throws Exception {
        return as(temp, send(MERGE, Map.of("username", user.getUsername(), "passwordEncrypted", encrypt(PASSWORD),
                "confirmBinding", confirm)));
    }

    @Test
    void verifiedAddressChangeDuringSetupSendsOnlyToTheOriginalAddress() throws Exception {
        var temp = firstLogin();
        User old = profile(temp, true);
        assertTrue(old.isEmailVerified());
        String replacement = "replacement-" + tag + "@example.test";
        var response = mvc.perform(as(temp, send(SETUP, Map.of("username", "new-" + tag, "email", replacement,
                        "passwordEncrypted", encrypt(PASSWORD))))).andExpect(status().isOk()).andReturn();
        User current = profile(browser(response), false);
        assertFalse(current.isEmailVerified());
        assertEquals(replacement, current.getEmail());
        String message = "第三方登录设置期间已更换联系邮箱";
        notice(old.getId(), message, "SENT");
        verify(mail).sendIdentityNotice(old.getEmail(), message);
        verify(mail, never()).sendIdentityNotice(eq(replacement), anyString());
    }

    @Test
    void providerEmailWithoutVerificationNeverBecomesTrusted() throws Exception {
        emailClaim = EmailClaim.UNVERIFIED;
        var temp = firstLogin();
        User old = profile(temp, true);
        assertFalse(old.isEmailVerified());
        assertNull(old.getEmail());
        var response = mvc.perform(as(temp, send(SETUP, Map.of("username", "new-" + tag, "email", email,
                        "passwordEncrypted", encrypt(PASSWORD))))).andExpect(status().isOk()).andReturn();
        User current = profile(browser(response), false);
        assertFalse(current.isEmailVerified());
        assertEquals(email, current.getEmail());
        verify(mail, never()).sendIdentityNotice(anyString(), anyString());
    }

    @Test
    void mergeNeedsConfirmationAndKeepsThePasswordUntilAnIndependentAuditedPasswordChange() throws Exception {
        User owner = member(true);
        email = owner.getEmail();
        var temp = firstLogin();
        User shell = profile(temp, true);
        assertNotEquals(owner.getId(), shell.getId());
        assertNull(shell.getEmail());
        assertFalse(shell.isEmailVerified());
        assertTrue(identities.findByUserIdOrderByCreatedAtDesc(owner.getId()).isEmpty());
        mvc.perform(as(temp, send(SETUP, Map.of("username", "new-" + tag, "email", email,
                        "passwordEncrypted", encrypt(PASSWORD)))))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.errorCode").value("EMAIL_TAKEN_MERGE_AVAILABLE"));
        mvc.perform(merge(temp, owner, false)).andExpect(status().isBadRequest());
        assertEquals(1, identities.findByUserIdOrderByCreatedAtDesc(shell.getId()).size());
        verify(mail, never()).sendIdentityNotice(anyString(), anyString());

        var response = mvc.perform(merge(temp, owner, true)).andExpect(status().isOk())
                .andExpect(jsonPath("$.data.username").value(owner.getUsername())).andReturn();
        Browser merged = browser(response);
        User after = profile(merged, false);
        assertEquals(owner.getId(), after.getId());
        assertEquals(owner.getPassword(), after.getPassword());
        assertFalse(users.existsById(shell.getId()));
        assertEquals(0, db.queryForObject("SELECT COUNT(*) FROM auth_sessions WHERE user_id=?", Integer.class, shell.getId()));
        assertEquals(subject, identities.findByUserIdOrderByCreatedAtDesc(owner.getId()).getFirst().getProviderSubject());
        String bound = "第三方账号已合并，原登录密码保持不变";
        notice(owner.getId(), bound, "SENT");
        verify(mail).sendIdentityNotice(owner.getEmail(), bound);
        await().atMost(Duration.ofSeconds(8)).untilAsserted(() ->
                assertEquals(1, audited(shell.getUsername(), "SETUP_MERGE", MERGE)));
        assertEquals(0, audited(owner.getUsername(), "CHANGE_PASSWORD", CHANGE));

        stepUp(merged);
        String next = "Changed-in-an-independent-request-23!";
        mvc.perform(as(merged, send(CHANGE, Map.of("oldPassword", encrypt(PASSWORD), "newPassword", encrypt(next)))))
                .andExpect(status().isOk());
        var updated = users.findById(owner.getId()).orElseThrow();
        assertFalse(passwords.matches(PASSWORD, updated.getPassword()));
        assertTrue(passwords.matches(next, updated.getPassword()));
        assertEquals(1, db.queryForObject("SELECT COUNT(*) FROM auth_sessions WHERE user_id=? AND revoked_at IS NULL",
                Integer.class, owner.getId()));
        assertEquals(owner.getId(), profile(merged, false).getId());
        String changed = "已修改登录密码，其他设备已退出";
        notice(owner.getId(), changed, "SENT");
        verify(mail).sendIdentityNotice(owner.getEmail(), changed);
        await().atMost(Duration.ofSeconds(8)).untilAsserted(() ->
                assertEquals(1, audited(owner.getUsername(), "CHANGE_PASSWORD", CHANGE)));
        passwordLogin(owner, next);
    }

    @Test
    void directBindingRequiresRecentVerificationReusesBindingsAndNotifiesOnEachStateChange() throws Exception {
        User owner = member(true);
        Browser browser = passwordLogin(owner, PASSWORD);
        mvc.perform(as(browser, send(OIDC + "/bind", Map.of("passwordEncrypted", encrypt(PASSWORD)))))
                .andExpect(status().is(428)).andExpect(jsonPath("$.errorCode").value("RECENT_AUTH_REQUIRED"));
        stepUp(browser);
        for (int i = 0; i < 2; i++) {
            var result = complete(start(browser), "/home?external=linked");
            assertNull(result.getResponse().getCookie(COOKIE));
        }
        var linked = identities.findByUserIdOrderByCreatedAtDesc(owner.getId());
        assertEquals(1, linked.size());
        assertEquals(subject, linked.getFirst().getProviderSubject());
        notice(owner.getId(), "已绑定第三方登录方式", "SENT");
        verify(mail, times(1)).sendIdentityNotice(owner.getEmail(), "已绑定第三方登录方式");
        verify(mail, never()).sendIdentityNotice(eq(email), anyString());
        var result = browser(complete(start(null), "/auth/login?external=complete"));
        assertEquals(owner.getId(), profile(result, false).getId());
        String path = IDENTITIES + "/" + linked.getFirst().getId() + "/disconnect";
        mvc.perform(as(result, send(path, Map.of()))).andExpect(status().is(428));
        stepUp(result);
        mvc.perform(as(result, send(path, Map.of()))).andExpect(status().isOk());
        assertTrue(identities.findByUserIdOrderByCreatedAtDesc(owner.getId()).isEmpty());
        notice(owner.getId(), "已解除第三方登录绑定", "SENT");
        verify(mail).sendIdentityNotice(owner.getEmail(), "已解除第三方登录绑定");
        assertEquals(owner.getPassword(), users.findById(owner.getId()).orElseThrow().getPassword());
    }

    @ParameterizedTest
    @ValueSource(strings = {"admin", "passkey"})
    void protectedAccountRequiresStartingTheLinkFromItsOwnSettings(String protection) throws Exception {
        User owner;
        if ("admin".equals(protection)) {
            owner = users.findByUsername("external-fixture-admin").orElseThrow();
        } else {
            owner = member(true);
            byte[] handle = SessionProofs.handle(owner.getId()).getBytes(UTF_8);
            db.update("INSERT INTO user_entities(id,name,display_name) VALUES(?,?,?)",
                    handle, SessionProofs.handle(owner.getId()), "Test member");
            // Only the existence of a credential matters to the enrollment policy.
            db.update("""
                INSERT INTO user_credentials(credential_id,user_entity_user_id,public_key,signature_count,
                    uv_initialized,backup_eligible,authenticator_transports,public_key_credential_type,
                    backup_state,created,label) VALUES(?,?,?,0,TRUE,FALSE,'internal','public-key',FALSE,CURRENT_TIMESTAMP,'fixture')
                """, tag.getBytes(UTF_8), handle, new byte[]{1});
        }
        var temp = firstLogin();
        User shell = profile(temp, true);
        mvc.perform(merge(temp, owner, true)).andExpect(status().isForbidden());
        assertEquals(shell.getId(), profile(temp, true).getId());
        assertEquals(1, identities.findByUserIdOrderByCreatedAtDesc(shell.getId()).size());
        assertTrue(identities.findByUserIdOrderByCreatedAtDesc(owner.getId()).isEmpty());
        assertEquals(owner.getPassword(), users.findById(owner.getId()).orElseThrow().getPassword());
        verify(mail, never()).sendIdentityNotice(anyString(), anyString());
    }

    @Test
    void rollbackDiscardsTheLocalNoticeAndDoesNotDispatchMail() {
        User owner = member(true);
        new TransactionTemplate(txManager).executeWithoutResult(tx -> {
            notices.notifyAccount(owner.getId(), "rolled back");
            assertEquals(1, notices.list(owner.getId()).size());
            verify(mail, never()).sendIdentityNotice(anyString(), anyString());
            tx.setRollbackOnly();
        });
        assertTrue(notices.list(owner.getId()).isEmpty());
        notices.notifyAccount(owner.getId(), "committed");
        notice(owner.getId(), "committed", "SENT");
        verify(mail, times(1)).sendIdentityNotice(anyString(), anyString());
        verify(mail).sendIdentityNotice(owner.getEmail(), "committed");
    }

    @ParameterizedTest
    @ValueSource(strings = {"LOCAL_ONLY", "UNAVAILABLE", "FAILED", "EXCEPTION"})
    void undeliveredNoticesRemainVisibleWithoutClaimingDelivery(String scenario) {
        User owner = member(!"LOCAL_ONLY".equals(scenario));
        if ("UNAVAILABLE".equals(scenario)) when(mail.isEnabled()).thenReturn(false);
        if ("FAILED".equals(scenario)) when(mail.sendIdentityNotice(anyString(), anyString())).thenReturn(false);
        if ("EXCEPTION".equals(scenario))
            when(mail.sendIdentityNotice(anyString(), anyString())).thenThrow(new IllegalStateException("fixture failure"));
        notices.notifyAccount(owner.getId(), "delivery test");
        String state = "EXCEPTION".equals(scenario) ? "FAILED" : scenario;
        notice(owner.getId(), "delivery test", state);
        assertEquals(1, notices.list(owner.getId()).size());
        if ("FAILED".equals(state)) verify(mail).sendIdentityNotice(owner.getEmail(), "delivery test");
        else verify(mail, never()).sendIdentityNotice(anyString(), anyString());
    }

    @Test
    void mergeKeepsTheOwnersVerifiedContactAndDoesNotMailTheTemporaryAddress() throws Exception {
        User owner = member(true);
        var temp = firstLogin();
        User shell = profile(temp, true);
        assertNotEquals(owner.getEmail(), shell.getEmail());
        assertTrue(shell.isEmailVerified());
        var response = mvc.perform(merge(temp, owner, true)).andExpect(status().isOk()).andReturn();
        User after = profile(browser(response), false);
        assertEquals(owner.getId(), after.getId());
        assertEquals(owner.getEmail(), after.getEmail());
        assertTrue(after.isEmailVerified());
        assertEquals(owner.getPassword(), after.getPassword());
        String message = "第三方账号已合并，原登录密码保持不变";
        notice(owner.getId(), message, "SENT");
        verify(mail).sendIdentityNotice(owner.getEmail(), message);
        verify(mail, never()).sendIdentityNotice(eq(shell.getEmail()), anyString());
        var again = browser(complete(start(null), "/auth/login?external=complete"));
        User returning = profile(again, false);
        assertEquals(owner.getId(), returning.getId());
        assertEquals(owner.getEmail(), returning.getEmail());
        assertTrue(returning.isEmailVerified());
    }
}
