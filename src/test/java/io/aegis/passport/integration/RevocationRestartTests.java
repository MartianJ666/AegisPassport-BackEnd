package io.aegis.passport.integration;

import java.io.File;
import java.net.URISyntaxException;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.jdbc.datasource.init.ResourceDatabasePopulator;
import static org.junit.jupiter.api.Assertions.*;

class RevocationRestartTests {
    /** A separate JVM exits with an unacknowledged, already expired lease. */
    public static final class FirstProcess {
        public static void main(String[] args) {
            var db=new JdbcTemplate(new DriverManagerDataSource(args[0],"sa",""));
            var store=new ReceiptStore(db,"pan");
            var change=store.begin(91L,31L,1L,"DISABLE");
            store.schedule(change,"pan",null);
            db.update("UPDATE app_receipt SET next_ms=1");
            long historical=System.currentTimeMillis()-61_000L;
            var job=store.due(historical).getFirst();
            if(store.claim(job,historical)==null)throw new IllegalStateException("Could not acquire test lease");
        }
    }
    private static String path(Class<?> type){
        try {
            return Path.of(type.getProtectionDomain().getCodeSource().getLocation().toURI()).toString();
        } catch(URISyntaxException e) {
            throw new IllegalStateException(e);
        }
    }
    @Test void expiredTaskCanBeRecoveredAfterProcessExit(@TempDir Path temp) throws Exception {
        var url="jdbc:h2:file:"+temp.resolve("receipts").toAbsolutePath().toString().replace('\\','/')+";MODE=MySQL";
        var ds=new DriverManagerDataSource(url,"sa","");
        new JdbcTemplate(ds).execute("CREATE TABLE users(id BIGINT PRIMARY KEY)");
        new ResourceDatabasePopulator(new ClassPathResource("db/migration/V18__revocation_receipts.sql")).execute(ds);
        var classpath=List.of(FirstProcess.class,ReceiptStore.class,Class.forName("org.h2.Driver"),
                JdbcTemplate.class,org.springframework.beans.factory.InitializingBean.class,
                org.springframework.core.SpringVersion.class,org.springframework.context.ApplicationContext.class,
                org.springframework.transaction.PlatformTransactionManager.class,
                org.apache.commons.logging.LogFactory.class,org.slf4j.Logger.class)
                .stream().map(RevocationRestartTests::path).distinct().collect(Collectors.joining(File.pathSeparator));
        String executable=System.getProperty("os.name").startsWith("Windows")?"java.exe":"java";
        var process=new ProcessBuilder(Path.of(System.getProperty("java.home"),"bin",executable).toString(),
                "-Xmx64m","-cp",classpath,FirstProcess.class.getName(),url)
                .redirectErrorStream(true).start();
        try {
            assertTrue(process.waitFor(30,TimeUnit.SECONDS));
            assertEquals(0,process.exitValue(),new String(process.getInputStream().readAllBytes(),java.nio.charset.StandardCharsets.UTF_8));
        } finally {
            if(process.isAlive())process.destroyForcibly().waitFor();
        }
        var store=new ReceiptStore(new JdbcTemplate(new DriverManagerDataSource(url,"sa","")),"pan");
        long now=System.currentTimeMillis();
        var job=store.due(now).getFirst();
        assertEquals("RUNNING",job.state());
        assertEquals(1,job.attempts());
        var lease=store.claim(job,now);
        assertNotNull(lease);
        assertNull(store.claim(job,now));
        assertTrue(store.finish(job,lease,"MANUAL","本地演练完成，未连接下游",now));
        assertEquals("MANUAL",store.recent(91L).getFirst().state());
        assertTrue(store.attempts(job.taskId(),0).stream().anyMatch(a->a.detail().contains("接管")));
    }
}
