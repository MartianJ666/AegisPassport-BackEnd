package io.aegis.passport.integration;

import io.aegis.passport.client.AdminAppAccessService;
import io.aegis.passport.client.OAuthClientRepository;
import io.aegis.passport.client.entity.OAuthClient;
import io.aegis.passport.common.exception.BusinessException;
import io.aegis.passport.oauth.OAuthGrantGuard;
import io.aegis.passport.rbac.PermissionCatalog;
import io.aegis.passport.rbac.annotation.RequirePermission;
import io.aegis.passport.security.PassportUserPrincipal;
import io.aegis.passport.contracts.RecentAuth;
import io.aegis.passport.user.AccountLifecycle;
import io.aegis.passport.user.UserRepository;
import io.aegis.passport.user.entity.User;
import java.security.Principal;
import java.time.Instant;
import java.util.*;
import org.junit.jupiter.api.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.*;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.annotation.Transactional;
import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest(properties={"spring.datasource.url=jdbc:h2:mem:recovery;MODE=MySQL;DB_CLOSE_DELAY=-1",
        "spring.flyway.enabled=false","spring.jpa.hibernate.ddl-auto=create-drop",
        "passport.bootstrap-admin.password=isolated-test-only","passport.jwt.secret=local-regression-only-secret-at-least-32bytes",
        "passport.upload.dir=build/test-uploads","passport.delivery.enabled=false",
        "passport.delivery.apps=gitea"})
@ActiveProfiles("local")
@Transactional
class LifecycleRecoveryTests {
    @Autowired AccountLifecycle lifecycle;
    @Autowired UserRepository users;
    @Autowired OAuthClientRepository clients;
    @Autowired ReceiptStore receipts;
    @Autowired RevocationWorker worker;
    @Autowired AdminAppAccessService policy;
    @Autowired OAuthGrantGuard guard;
    @Autowired JdbcTemplate db;
    private User account;
    private OAuthClient app;
    private Long uid;

    @BeforeEach void arrange(){
        app=clients.saveAndFlush(OAuthClient.builder().clientId("gitea").clientName("Local test")
                .clientSecret("fixture").redirectUris("https://example.invalid/cb").build());
        account=users.saveAndFlush(User.builder().username("fixture-subject").password("synthetic").build());
        uid=account.getId();
        var operator=new PassportUserPrincipal(User.builder().id(uid+1).username("reviewer").build(),Set.of("admin"),Set.of());
        SecurityContextHolder.getContext().setAuthentication(UsernamePasswordAuthenticationToken.authenticated(
                operator,null,operator.getAuthorities()));
    }
    @AfterEach void clear(){SecurityContextHolder.clearContext();}
    private ReceiptStore.Job newest(String app) {
        return receipts.recent(uid).getFirst().items().stream().filter(j->j.app().equals(app)).findFirst().orElseThrow();
    }
    private void issueUntil(Instant expiry) {
        var principal=new PassportUserPrincipal(account,Set.of(),Set.of());
        var client=RegisteredClient.withId(app.getId().toString()).clientId(app.getClientId())
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri(app.getRedirectUris()).build();
        var grant=OAuth2Authorization.withRegisteredClient(client)
                .principalName(account.getUsername())
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .attribute(Principal.class.getName(),UsernamePasswordAuthenticationToken.authenticated(principal,null,principal.getAuthorities()))
                .accessToken(new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER,"fixture",Instant.now(),expiry)).build();
        guard.store(grant,false,null,()->{});
    }
    @Test void shortenedLifetimeNeverHidesPreviouslyIssuedAccess(){
        var longest=Instant.now().plusSeconds(24*3600);
        issueUntil(longest);
        issueUntil(Instant.now().plusSeconds(300));
        assertEquals(longest.toEpochMilli(),db.queryForObject("SELECT expires_ms FROM issued_token_deadline WHERE user_id=?",Long.class,uid));
        lifecycle.setEnabled(uid,false);
        assertTrue(newest("offline-jwt").waitUntilMs()>=longest.toEpochMilli()+60_000L);
    }
    @Test void onlyExplicitlySelectedAdaptersReceiveWork() {
        lifecycle.setEnabled(uid,false);
        assertEquals(List.of("gitea","offline-jwt","passport"),
                receipts.recent(uid).getFirst().items().stream().map(ReceiptStore.Job::app).toList());
    }
    @Test void restorationCarriesOpenChecksAndLeavesCredentialsRetired(){
        lifecycle.setEnabled(uid,false);
        var pending=newest("gitea");
        String lease=receipts.claim(pending,System.currentTimeMillis());
        long deadline=newest("offline-jwt").waitUntilMs();
        lifecycle.setEnabled(uid,true);
        assertEquals("MANUAL",newest("gitea").state());
        assertEquals("RESTORE",newest("gitea").operation());
        assertEquals(deadline,newest("offline-jwt").waitUntilMs());
        assertEquals(1,receipts.recent(uid,true,0).size());
        assertNotEquals("COMPLETE",receipts.recent(uid).getFirst().state());
        assertFalse(receipts.finish(pending,lease,"CONFIRMED","late",0));
        receipts.resolve(newest("gitea").taskId(),true,null);
        worker.dispatch(newest("gitea"));
        assertEquals("MANUAL",newest("gitea").state());
    }
    @Test void grantingNewAccessInvalidatesThePreviousDeliveryLease(){
        policy.set(uid,"gitea","deny",null);
        var pending=newest("gitea");
        String lease=receipts.claim(pending,System.currentTimeMillis());
        policy.set(uid,"gitea","default",null);
        assertFalse(receipts.finish(pending,lease,"CONFIRMED","late",0));
        assertEquals("MANUAL",newest("gitea").state());
        assertTrue(newest("gitea").revision()>pending.revision());
    }
    @Test void disabledWithUnfinishedChecksCannotBeDeleted(){
        lifecycle.setEnabled(uid,false);
        assertThrows(BusinessException.class,()->lifecycle.beforeDelete(account));
    }
    @Test void departureForgetsPersonalApprovalButRetainsDenialsAndOtherMembers(){
        String other="999999";
        app.setAllowedUsers(uid+","+other);
        app.setAllowedUserExpirations(Map.of(uid.toString(),9_000_000_000_000L,other,9_000_000_000_000L));
        app.setDeniedUsers("321");
        clients.saveAndFlush(app);
        db.update("""
            INSERT INTO oauth_consents(client_id,principal_name,remember,created_at)
            VALUES('gitea',?,TRUE,CURRENT_TIMESTAMP)
            """,account.getUsername());
        db.update("""
            INSERT INTO access_review(id,user_id,client_id,requested_by,hours_valid,reason,policy_version,status,created_ms)
            VALUES('local-request',?,'gitea',123,2,'fixture','initial','PENDING',1)
            """,uid);
        lifecycle.setEnabled(uid,false);
        clients.flush();
        assertEquals(0,db.queryForObject("SELECT COUNT(*) FROM oauth_consents WHERE principal_name=?",Integer.class,account.getUsername()));
        assertEquals("SUPERSEDED",db.queryForObject("SELECT status FROM access_review WHERE id='local-request'",String.class));
        assertEquals(other,app.getAllowedUsers());
        assertEquals(Set.of(other),app.getAllowedUserExpirations().keySet());
        assertEquals("321",app.getDeniedUsers());
    }
    @Test void reviewNeedsDedicatedPermissionAndRecentAuthentication() throws Exception {
        var operation=ReceiptsController.class.getDeclaredMethod("resolve",String.class,ReceiptsController.Resolve.class);
        assertNotNull(operation.getAnnotation(RecentAuth.class));
        var rules=operation.getAnnotation(RequirePermission.class);
        assertTrue(rules.requireAll());
        assertTrue(Set.of(rules.value()).containsAll(Set.of(PermissionCatalog.LIFECYCLE_REVIEW,
                PermissionCatalog.AUDIT_READ,PermissionCatalog.USER_WRITE)));
    }
}
