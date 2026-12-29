package io.aegis.passport.client;

import io.aegis.passport.apikey.*;
import io.aegis.passport.client.entity.OAuthClient;
import io.aegis.passport.common.exception.BusinessException;
import io.aegis.passport.organization.*;
import io.aegis.passport.organization.entity.Organization;
import io.aegis.passport.rbac.RoleRepository;
import io.aegis.passport.rbac.entity.Role;
import io.aegis.passport.security.PassportUserPrincipal;
import io.aegis.passport.user.*;
import io.aegis.passport.user.entity.User;
import java.time.Instant;
import java.util.*;
import org.junit.jupiter.api.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.annotation.Transactional;
import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest(properties={"passport.passkeys.origin=https://auth.example.com", "passport.delivery.apps=gitea,pan,dzzoffice","spring.datasource.url=jdbc:h2:mem:governance;MODE=MySQL;DB_CLOSE_DELAY=-1","spring.flyway.enabled=false","spring.jpa.hibernate.ddl-auto=create-drop","passport.bootstrap-admin.password=isolated-test-only","passport.jwt.secret=local-regression-only-secret-at-least-32bytes","passport.upload.dir=build/test-uploads"})
@ActiveProfiles("local")
@Transactional
class GovernanceTests {
    @Autowired UserRepository users;
    @Autowired RoleRepository roles;
    @Autowired OrganizationRepository orgs;
    @Autowired OAuthClientRepository apps;
    @Autowired AccessPlanning plans;
    @Autowired AccessReviews reviews;
    @Autowired AdminAppAccessService grants;
    @Autowired ApiKeyService keys;
    @Autowired ApiKeyRepository allKeys;
    @Autowired jakarta.persistence.EntityManager em;
    @Autowired org.springframework.jdbc.core.JdbcTemplate db;
    User admin, applicant, target;
    OAuthClient app;
    Organization source,destination;
    User sample(String name,String role) {
        return users.saveAndFlush(User.builder().username("gov-"+name).password("fixture")
            .roles(new HashSet<>(Set.of(roles.findByCode(role).orElseThrow()))).primaryRole(role).build());
    }
    void as(User u) {
        var p=new PassportUserPrincipal(u,Set.of("admin"),Set.of("*"));
        SecurityContextHolder.getContext().setAuthentication(UsernamePasswordAuthenticationToken.authenticated(p,null,p.getAuthorities()));
    }
    @BeforeEach void setup() {
        admin=sample("reviewer","admin");applicant=sample("requester","admin");target=sample("subject","member");
        source=orgs.saveAndFlush(Organization.builder().name("Test A").build());
        destination=orgs.saveAndFlush(Organization.builder().name("Test B").build());
        target.setOrganizationId(source.getId());
        target.setOrgName(source.getName());
        var local=roles.saveAndFlush(Role.builder().code("regional").name("Regional").organizationId(source.getId()).build());
        target.getRoles().add(local);
        users.saveAndFlush(target);
        app=apps.saveAndFlush(OAuthClient.builder().clientId("gov-client").clientName("Test")
            .clientSecret("fixture").redirectUris("https://example.invalid/return").allowedRoles("regional").build());
        as(applicant);
    }
    @AfterEach void clear(){SecurityContextHolder.clearContext();}
    @Autowired UserService accounts;
    @Autowired io.aegis.passport.user.SecurityViolationService bans;

    @Test void administratorMustKeepOwnPlatformRole() {
        assertThrows(BusinessException.class, () -> accounts.assignRoles(applicant.getId(), Set.of("member")));
        assertTrue(applicant.getRoles().stream().anyMatch(r -> "admin".equals(r.getCode())));
    }
    @Test void administratorCannotLockSelf() {
        var edit = new io.aegis.passport.user.dto.UserDtos.AdminUpdateUserRequest();
        edit.setLocked(true);
        assertThrows(BusinessException.class, () -> accounts.adminUpdateUser(applicant.getId(),edit,null));
        assertFalse(applicant.isLocked());
    }
    @Test void administratorCannotBanSelf() {
        assertThrows(BusinessException.class, () -> bans.setBan(applicant.getId(),true,1));
        assertFalse(applicant.isBanned());
    }
    @Test void administratorCannotDisableSelfInBatch() {
        assertThrows(BusinessException.class, () -> accounts.batchSetEnabled(List.of(applicant.getId()),false));
        assertTrue(applicant.isEnabled());
    }
    @Test void transferDropsOnlyScopedRoleAndGrantsAndAudits() {
        grants.set(target.getId(),app.getClientId(),"allow",2);
        var plan=plans.preview(target.getId(),destination.getId(),null);
        assertEquals(List.of("member"),plan.afterRoles());
        assertTrue(plan.apps().stream().filter(v->v.clientId().equals(app.getClientId())).findFirst().orElseThrow().grantRemoved());
        assertFalse(plan.apps().stream().filter(v->v.clientId().equals(app.getClientId())).findFirst().orElseThrow().after().allowed());
        assertEquals(source.getId(),target.getOrganizationId());
        plans.update(target,destination.getId(),null,plan.version(),true);
        em.flush();
        assertEquals(destination.getId(),target.getOrganizationId());
        assertFalse(ClientAccessPolicy.allowed(app,target));
        assertEquals(1L,db.queryForObject("SELECT COUNT(*) FROM access_change WHERE policy_version=?",Long.class,plan.version()));
    }
    @Test void changedClientRequiresNewPreview() {
        var plan=plans.preview(target.getId(),destination.getId(),null);
        app.setAllowedRoles("member");apps.saveAndFlush(app);
        assertThrows(BusinessException.class,()->plans.update(target,destination.getId(),null,plan.version(),true));
        assertEquals(source.getId(),target.getOrganizationId());
    }
    @Test void cannotAssignScopedRoleOutsideItsOrganization(){
        assertThrows(BusinessException.class,()->plans.preview(target.getId(),destination.getId(),Set.of("regional")));
    }
    @Test void explicitDenialBlocksApproval() {
        grants.set(target.getId(),app.getClientId(),"deny",null);
        assertThrows(BusinessException.class,()->reviews.request(target.getId(),app.getClientId(),1,"Test"));
    }
    @Test void twoPersonGrantRequiresIndependentApprovalAndIsSingleUse() {
        var id=reviews.request(target.getId(),app.getClientId(),1,"Test");
        assertThrows(BusinessException.class,()->reviews.decide(id,true));
        as(admin);reviews.decide(id,true);
        assertNotNull(reviews.recent().getFirst().expiresMs());
        assertThrows(BusinessException.class,()->reviews.decide(id,true));
    }
    @Test void emptyUnknownOrFullKeyRequiresDifferentProcess() {
        for(String scope:List.of("", "all","verify,profile","unknown"))
            assertThrows(BusinessException.class,()->keys.issue(target.getId(),"Test",scope,Instant.now().plusSeconds(3600),"passport",false));
        assertThrows(BusinessException.class,()->keys.issue(target.getId(),"Test","verify",null,"passport",false));
    }
    @Test void leastPrivilegeAndRotation(){
        var r=keys.issue(target.getId(),"Test","verify",Instant.now().plusSeconds(3600),"passport",false);
        var id=(Long)r.get("id");String k=(String)r.get("apiKey"),s=(String)r.get("apiSecret");
        assertFalse(keys.verify(k,s,"passport","verify").containsKey("username"));
        assertEquals(false,keys.verify(k,s,"passport","profile").get("valid"));
        assertEquals(false,keys.verify(k,s,"other","verify").get("valid"));
        assertEquals(false,keys.verify(k,s,null,null).get("valid"));
        keys.rotate(id,target.getId(),"verify",Instant.now().plusSeconds(7200),"passport");
        assertEquals(true,keys.verify(k,s,"passport","verify").get("valid"));
        keys.finishRotation(id,target.getId());
        assertEquals(false,keys.verify(k,s,"passport","verify").get("valid"));
        assertThrows(BusinessException.class,()->keys.toggleMine(id,target.getUsername()));
    }
    @Test void oldKeysRemainCompatible(){
        var r=keys.issue(target.getId(),"Test","verify",Instant.now().plusSeconds(3600),"passport",false);
        var entity=allKeys.findById((Long)r.get("id")).orElseThrow();
        entity.setScopes(null);entity.setConsumerId(null);
        var reply=keys.verify((String)r.get("apiKey"),(String)r.get("apiSecret"),null,null);
        assertEquals(target.getUsername(),reply.get("username"));
        assertEquals(true,reply.get("valid"));
    }
    @Test void approvedMachineCredentialCanBeCollectedOnceAndTransferred() {
        var id=keys.apply("Test","passport",true,Instant.now().plusSeconds(3600),"integration");
        assertThrows(BusinessException.class,()->keys.decide(id,true));
        as(admin);keys.decide(id,true);
        as(applicant);var r=keys.collect(id);
        assertThrows(BusinessException.class,()->keys.collect(id));
        assertThrows(BusinessException.class,()->keys.retirePersonal(applicant.getId()));
        keys.handoff((Long)r.get("id"),target.getId());
        keys.retirePersonal(applicant.getId());
        var result=keys.verify((String)r.get("apiKey"),(String)r.get("apiSecret"),"passport","profile");
        assertTrue(result.containsKey("subject"));
        assertFalse(result.containsKey("username"));
    }
    @Autowired AccountLifecycle lifecycle;
    @Autowired io.aegis.passport.integration.ReceiptStore receipts;
    @Autowired io.aegis.passport.integration.RevocationWorker worker;
    @Autowired io.aegis.passport.session.SessionService sessions;
    @Test void departureIsIdempotentAndOfflineAppsAreNotConfirmed() {
        var s=sessions.create(target,new org.springframework.mock.web.MockHttpServletRequest(),"TEST");
        var key=keys.issue(target.getId(),"Test","verify",Instant.now().plusSeconds(3600),"passport",false);
        var event=lifecycle.setEnabled(target.getId(),false);
        assertEquals(event,lifecycle.setEnabled(target.getId(),false));
        em.flush();em.clear();
        assertFalse(sessions.active(s.getId(),target.getId()));
        assertFalse(users.findById(target.getId()).orElseThrow().isEnabled());
        var batch=receipts.recent(target.getId()).getFirst();
        assertEquals(5,batch.required());
        assertEquals(1,batch.confirmed());
        assertEquals(1,receipts.recent(target.getId()).size());
        var due=receipts.due(System.currentTimeMillis());
        assertEquals(3,due.size());
        due.forEach(worker::dispatch);
        assertEquals("MANUAL",receipts.recent(target.getId()).getFirst().state());
        lifecycle.setEnabled(target.getId(),true);
        em.flush();em.clear();
        assertEquals(false,keys.verify((String)key.get("apiKey"),(String)key.get("apiSecret")).get("valid"));
        assertFalse(sessions.active(s.getId(),target.getId()));
    }
    @Test void leaseRecoveryAndLateReplyCannotUndoRestoration() {
        lifecycle.setEnabled(target.getId(),false);
        long now=System.currentTimeMillis();
        var j=receipts.due(now).getFirst();
        String first=receipts.claim(j,now);
        assertNotNull(first);
        assertNull(receipts.claim(j,now));
        var recovered=receipts.due(now+61000).stream().filter(k->k.taskId().equals(j.taskId())).findFirst().orElseThrow();
        var next=receipts.claim(recovered,now+61000);
        assertNotNull(next);
        assertFalse(receipts.finish(j,first,"CONFIRMED","stale",now));
        lifecycle.setEnabled(target.getId(),true);
        assertFalse(receipts.finish(recovered,next,"CONFIRMED","late",now));
        assertEquals("SUPERSEDED",db.queryForObject("SELECT state FROM app_receipt WHERE task_id=?",String.class,j.taskId()));
    }
    @Test void selfDisablePrevented(){
        assertThrows(BusinessException.class,()->lifecycle.setEnabled(applicant.getId(),false));
    }
    @Autowired io.aegis.passport.security.SessionProofs proofs;
    @Autowired io.aegis.passport.security.PasskeyService passkeys;
    @Test void stepUpTiedToSessionAndExpires() {
        var request=new org.springframework.mock.web.MockHttpServletRequest();
        var s=sessions.create(applicant,request,"TEST");
        assertFalse(proofs.fresh(applicant.getId(),s.getId()));
        assertThrows(BusinessException.class,()->proofs.require(request));
        proofs.mark(applicant.getId(),s.getId(),"PASSWORD");
        assertTrue(proofs.fresh(applicant.getId(),s.getId()));
        assertFalse(proofs.fresh(admin.getId(),s.getId()));
        db.update("UPDATE session_proof SET verified_ms=1 WHERE session_id=?",s.getId());
        assertFalse(proofs.fresh(applicant.getId(),s.getId()));
    }
    @Test void passkeyRegistrationRequiresLoginDomainAndRecentProof(){
        var request=new org.springframework.mock.web.MockHttpServletRequest();
        var s=sessions.create(applicant,request,"TEST");
        request.addHeader("Origin","https://sso.example.com");
        assertThrows(BusinessException.class,()->passkeys.options(request,true));
        request.removeHeader("Origin");request.addHeader("Origin","https://auth.example.com");
        assertThrows(BusinessException.class,()->passkeys.options(request,true));
        proofs.mark(applicant.getId(),s.getId(),"PASSWORD");
        var options=passkeys.options(request,true);
        assertTrue(options.toString().contains("auth.example.com"));
        assertTrue(options.toString().contains("required"));
        assertThrows(BusinessException.class,()->passkeys.finish(request,true,"{}","Demo"));
        assertThrows(BusinessException.class,()->passkeys.finish(request,true,"{}","Demo"));
        assertFalse(proofs.enrolled(applicant.getId()));
    }
}
