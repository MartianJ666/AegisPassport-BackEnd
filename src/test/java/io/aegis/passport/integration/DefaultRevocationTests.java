package io.aegis.passport.integration;

import io.aegis.passport.client.AccessPlanning;
import io.aegis.passport.common.exception.BusinessException;
import io.aegis.passport.user.AccountLifecycle;
import io.aegis.passport.user.UserRepository;
import io.aegis.passport.user.entity.User;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.annotation.Transactional;
import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest(properties={"spring.datasource.url=jdbc:h2:mem:defaultReceipts;MODE=MySQL;DB_CLOSE_DELAY=-1",
        "spring.flyway.enabled=false","spring.jpa.hibernate.ddl-auto=create-drop",
        "passport.bootstrap-admin.password=isolated-test-only","passport.jwt.secret=local-regression-only-secret-at-least-32bytes",
        "passport.upload.dir=build/test-uploads","passport.delivery.enabled=false"})
@ActiveProfiles("local")
@Transactional
class DefaultRevocationTests {
    @Autowired AccountLifecycle lifecycle;
    @Autowired UserRepository users;
    @Autowired ReceiptStore receipts;
    @Autowired RevocationWorker worker;
    @Autowired JdbcTemplate db;
    private User account;
    private Long uid;

    @BeforeEach void arrange() {
        account=users.saveAndFlush(User.builder().username("default-receipt-subject").password("synthetic").build());
        uid=account.getId();
        assertTrue(receipts.downstreamApps().isEmpty());
    }

    private void expireOfflineToken() {
        int updated=db.update("""
                UPDATE app_receipt SET next_ms=1,wait_until_ms=1
                WHERE user_id=? AND app='offline-jwt' AND state='PENDING'
                """,uid);
        assertEquals(1,updated);
        receipts.due(System.currentTimeMillis()).forEach(worker::dispatch);
    }

    @Test void deletionIsAllowedAfterLocalInvalidationAndOfflineExpiry() {
        lifecycle.setEnabled(uid,false);
        users.flush();
        var batch=receipts.recent(uid).getFirst();
        assertEquals(List.of("offline-jwt","passport"),batch.items().stream().map(ReceiptStore.Job::app).toList());
        assertEquals(1,batch.confirmed());
        assertTrue(batch.items().getFirst().waitUntilMs()>System.currentTimeMillis());
        assertTrue(receipts.due(System.currentTimeMillis()).isEmpty());
        expireOfflineToken();
        assertEquals("COMPLETE",receipts.recent(uid).getFirst().state());
        assertDoesNotThrow(()->lifecycle.beforeDelete(account));
    }

    @Test void lostAccessAloneDoesNotEnableAnAdapter() {
        lifecycle.changed(new AccessPlanning.PolicyChanged(uid,"fixture",List.of("gitea","pan","dzzoffice")));
        var batch=receipts.recent(uid).getFirst();
        assertEquals(List.of("offline-jwt","passport"),batch.items().stream().map(ReceiptStore.Job::app).toList());
    }

    @Test void changedConfigurationCarriesOpenChecksToTheNewRevision() {
        var previous=new ReceiptStore(db,"pan");
        var change=previous.begin(uid,null,account.getAccessVersion(),"POLICY");
        previous.schedule(change,"pan",null);
        var original=previous.outstanding(uid).getFirst();
        var lease=previous.claim(original,System.currentTimeMillis());
        assertNotNull(lease);

        lifecycle.setEnabled(uid,false);
        users.flush();
        assertFalse(previous.finish(original,lease,"CONFIRMED","late",0));
        expireOfflineToken();
        var open=receipts.outstanding(uid);
        assertEquals(1,open.size());
        assertEquals("pan",open.getFirst().app());
        assertEquals("MANUAL",open.getFirst().state());
        assertTrue(open.getFirst().revision()>original.revision());
        assertEquals("SUPERSEDED",receipts.recent(uid).getLast().state());
        assertThrows(BusinessException.class,()->lifecycle.beforeDelete(account));
    }
}
