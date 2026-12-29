package io.aegis.passport.integration;

import com.sun.net.httpserver.HttpServer;
import io.aegis.passport.client.OAuthClientRepository;
import io.aegis.passport.common.exception.BusinessException;
import io.aegis.passport.security.PassportUserPrincipal;
import io.aegis.passport.user.UserRepository;
import io.aegis.passport.user.entity.User;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.jdbc.datasource.init.ResourceDatabasePopulator;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import tools.jackson.databind.ObjectMapper;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class RevocationDeliveryTests {
    private final UserRepository users=mock(UserRepository.class);
    private final OAuthClientRepository apps=mock(OAuthClientRepository.class);
    private final MockEnvironment env=new MockEnvironment();
    private final ObjectMapper json=new ObjectMapper();
    private final User member=User.builder().id(41L).username("test-member").accessVersion(1).enabled(false).build();
    private final List<String> ids=new CopyOnWriteArrayList<>();
    private final AtomicInteger calls=new AtomicInteger();
    private volatile int status=200;
    private volatile String mode="complete";
    private volatile Runnable onReply=()->{};
    private HttpServer server;
    private ReceiptStore store;
    private JdbcTemplate db;
    private String url;

    @BeforeEach void prepare() throws Exception {
        var ds=new DriverManagerDataSource("jdbc:h2:mem:delivery-"+UUID.randomUUID()+";MODE=MySQL;DB_CLOSE_DELAY=-1","sa","");
        db=new JdbcTemplate(ds);
        db.execute("CREATE TABLE users(id BIGINT PRIMARY KEY)");
        new ResourceDatabasePopulator(new ClassPathResource("db/migration/V18__revocation_receipts.sql")).execute(ds);
        store=new ReceiptStore(db,"gitea,pan,dzzoffice");
        when(users.findById(member.getId())).thenReturn(Optional.of(member));
        when(users.findByUsername(member.getUsername())).thenReturn(Optional.of(member));
        server=HttpServer.create(new InetSocketAddress("127.0.0.1",0),0);
        server.createContext("/receipt",exchange->{
            try(exchange) {
                calls.incrementAndGet();
                var request=json.readTree(exchange.getRequestBody());
                var task=exchange.getRequestHeaders().getFirst("Idempotency-Key");
                ids.add(task);
                if(!"Bearer local-only".equals(exchange.getRequestHeaders().getFirst("Authorization"))
                        || !"POST".equals(exchange.getRequestMethod()) || !task.equals(request.path("taskId").asString())
                        || !"revoke".equals(request.path("action").asString())) {
                    exchange.sendResponseHeaders(401,-1);
                    return;
                }
                var response=json.createObjectNode();
                for(String k:List.of("taskId","changeId","version","application","subject"))response.set(k,request.path(k));
                response.put("state","revoked");
                var checks=response.putObject("checks");
                for(var key:request.path("requiredChecks"))checks.put(key.asString(),true);
                switch(mode) {
                    case "wrong-subject" -> response.put("subject",234);
                    case "wrong-task" -> response.put("taskId","other");
                    case "wrong-change" -> response.put("changeId","other");
                    case "wrong-app" -> response.put("application","other");
                    case "old-version" -> response.put("version",0);
                    case "wrong-type" -> response.put("version",1.1);
                    case "partial" -> checks.remove("sessions");
                    case "unapplied" -> checks.put("sessions",false);
                    case "accepted" -> response.put("state","accepted");
                    case "failed" -> response.put("state","failed");
                }
                onReply.run();
                String text=switch(mode) {
                    case "large" -> "x".repeat(4097);
                    case "invalid-json" -> "local-test-body-which-must-never-be-logged";
                    case "trailing" -> json.writeValueAsString(response)+" {}";
                    default -> json.writeValueAsString(response);
                };
                byte[] body=text.getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(status,body.length);
                exchange.getResponseBody().write(body);
            }
        });
        server.start();
        url="http://127.0.0.1:"+server.getAddress().getPort()+"/receipt";
    }
    @AfterEach void shutdown(){
        SecurityContextHolder.clearContext();
        if(server!=null)server.stop(0);
        db.execute("SHUTDOWN");
    }

    private RevocationWorker worker(){return new RevocationWorker(store,users,apps,env);}
    private ReceiptStore.Job start(String app){
        String id=store.begin(member.getId(),77L,1L,"DISABLE");
        store.schedule(id,app,null);
        env.setProperty("passport.delivery."+app+".url",url);
        env.setProperty("passport.delivery."+app+".key","local-only");
        return job();
    }
    private ReceiptStore.Job job(){return store.recent(member.getId()).getFirst().items().getFirst();}
    private void again(){db.update("UPDATE app_receipt SET next_ms=0");worker().pump();}
    private void as(long id){
        var p=new PassportUserPrincipal(User.builder().id(id).username("admin").build(),Set.of("admin"),Set.of());
        SecurityContextHolder.getContext().setAuthentication(UsernamePasswordAuthenticationToken.authenticated(p,null,p.getAuthorities()));
    }

    @ParameterizedTest @ValueSource(strings={"gitea","pan","dzzoffice"})
    void acceptanceIsNotCompletionAndRetriesUseSameTask(String application){
        var initial=start(application);
        status=202;worker().dispatch(initial);
        assertEquals("ACCEPTED",job().state());
        assertNull(job().confirmedMs());
        assertEquals(1,store.recent(null,true,0).size());
        assertTrue(store.recent(member.getId(),true,1).isEmpty());
        status=200;mode="partial";again();
        assertEquals("ACCEPTED",job().state());
        mode="unapplied";again();
        assertEquals("ACCEPTED",job().state());
        mode="complete";again();
        assertEquals("CONFIRMED",job().state());
        assertEquals("COMPLETE",store.recent(null).getFirst().state());
        assertTrue(store.recent(null,true,0).isEmpty());
        assertEquals(List.of(initial.taskId(),initial.taskId(),initial.taskId(),initial.taskId()),ids);
        worker().dispatch(initial);
        assertEquals(4,calls.get());
    }
    @ParameterizedTest @ValueSource(strings={"wrong-task","wrong-subject","wrong-change","wrong-app","old-version",
            "wrong-type","large","invalid-json","trailing"})
    void invalidResponsesCannotComplete(String problem){
        mode=problem;
        var j=start("pan");worker().dispatch(j);
        assertEquals("RETRY",job().state());
        assertTrue(job().nextMs()>=job().createdMs()+15_000);
        assertFalse(store.attempts(j.taskId(),0).toString().contains("local-test-body"));
    }
    @Test void restartLeaseAndEightFailuresRequireManualReview(){
        var j=start("gitea");
        String lostLease=store.claim(j,System.currentTimeMillis());
        assertNotNull(lostLease);
        db.update("UPDATE app_receipt SET next_ms=0");
        assertFalse(store.finish(j,lostLease,"CONFIRMED","late",0));
        // Drop every worker and store instance. Only committed JDBC state survives.
        store=new ReceiptStore(new JdbcTemplate(Objects.requireNonNull(db.getDataSource())),"gitea");
        status=503;
        for(int i=0;i<7;i++)again();
        assertEquals("MANUAL",job().state());
        assertEquals(8,job().attempts());
        assertTrue(store.attempts(j.taskId(),0).stream().anyMatch(a->a.detail().contains("接管")));
        assertEquals(7,calls.get());
        again();
        assertEquals(7,calls.get());
        as(77L);
        store.resolve(j.taskId(),true,null);
        assertEquals("PENDING",job().state());
        status=200;worker().pump();
        assertEquals("CONFIRMED",job().state());
        assertTrue(store.attempts(j.taskId(),0).stream().anyMatch(a->Objects.equals(a.actorId(),77L)));
    }
    @Test void lateExternalConfirmationCannotReplaceNewerDecision(){
        var j=start("pan");
        onReply=()->store.supersede(j,2L);
        worker().dispatch(j);
        assertEquals("SUPERSEDED",job().state());
        assertNull(job().confirmedMs());
        assertEquals("SUPERSEDED",store.recent(null).getFirst().state());
    }
    @Test void manualEvidenceRequiresAnotherAccountAndIsImmutable(){
        var j=start("gitea");
        env.setProperty("passport.delivery.gitea.url","");
        worker().dispatch(j);
        assertEquals("MANUAL",job().state());
        assertEquals(0,calls.get());
        as(member.getId());
        assertThrows(BusinessException.class,()->store.resolve(j.taskId(),false,"CASE-123"));
        as(77L);
        assertThrows(BusinessException.class,()->store.resolve(j.taskId(),false,"free text"));
        store.resolve(j.taskId(),false,"CASE-123");
        assertEquals("CONFIRMED",job().state());
        assertEquals(77L,job().confirmedBy());
        assertEquals(1,job().attempts());
        assertTrue(store.attempts(j.taskId(),0).stream().anyMatch(a->a.detail().contains("CASE-123") && a.actorId()==77L));
        assertThrows(BusinessException.class,()->store.resolve(j.taskId(),true,null));
    }
    @Test void offlineTokenCannotBeManuallyReleased(){
        var id=store.begin(member.getId(),77L,1,"DISABLE");
        store.schedule(id,"offline-jwt",System.currentTimeMillis()+60_000);
        assertTrue(store.due(System.currentTimeMillis()).isEmpty());
        db.update("UPDATE app_receipt SET state='RETRY'");
        as(77L);
        assertThrows(BusinessException.class,()->store.resolve(job().taskId(),false,"CASE-123"));
        db.update("UPDATE app_receipt SET wait_until_ms=1");
        again();
        assertEquals("CONFIRMED",job().state());
    }
    @Test void failClosedWhenCurrentAccountVersionDiffers(){
        var j=start("dzzoffice");
        member.setAccessVersion(2L);
        worker().dispatch(j);
        assertEquals(0,calls.get());
        assertEquals("MANUAL",job().state());
    }
    @Test void removedAdapterLeavesExistingWorkForReviewWithoutSending() {
        var j=start("pan");
        // Simulate removing an adapter on restart while its endpoint and key are still set.
        store=new ReceiptStore(db,"");
        worker().pump();
        assertEquals(0,calls.get());
        assertEquals("MANUAL",job().state());
        assertTrue(store.hasUnfinished(member.getId()));
        as(77L);
        store.resolve(j.taskId(),false,"CASE-123");
        assertFalse(store.hasUnfinished(member.getId()));
        assertTrue(store.attempts(j.taskId(),0).stream().anyMatch(a->a.state().equals("MANUAL")));
    }
    @Test void adapterConfigurationIsExplicitAndDeduplicated() {
        assertEquals(List.of(),new ReceiptStore(db,"  ").downstreamApps());
        assertEquals(List.of("pan","gitea"),new ReceiptStore(db," pan, gitea,pan ").downstreamApps());
        assertThrows(IllegalArgumentException.class,()->new ReceiptStore(db,"unknown"));
        assertThrows(IllegalArgumentException.class,()->new ReceiptStore(db,"pan,,gitea"));
        assertThrows(IllegalArgumentException.class,()->new ReceiptStore(db,"offline-jwt"));
        var empty=new ReceiptStore(db,"");
        String id=empty.begin(member.getId(),77L,1L,"DISABLE");
        assertThrows(IllegalArgumentException.class,()->empty.schedule(id,"pan",null));
        assertThrows(IllegalArgumentException.class,()->empty.schedule(id,"offline-jwt",null));
    }
    @Test void disabledDeliverySwitchDoesNotConsumeWork(){
        start("pan");
        env.setProperty("passport.delivery.enabled","false");
        worker().pump();
        assertEquals("PENDING",job().state());
        assertEquals(0,calls.get());
    }
}
