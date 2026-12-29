package io.aegis.passport.config;

import java.util.List;

import org.junit.jupiter.api.Test;
import org.springframework.boot.availability.ApplicationAvailability;
import org.springframework.boot.availability.ReadinessState;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class RolloutProbeTests {
    private static final String PROBE = "a".repeat(64);
    private static final String URL = "/.well-known/openid-configuration";
    private static final String RESULT = "X-Passport-Instance";
    private final JdbcOperations db = mock(JdbcOperations.class);
    private final ApplicationAvailability app = mock(ApplicationAvailability.class);
    private final RoleCodeCache cache = mock(RoleCodeCache.class);
    private final RolloutProbe probe = new RolloutProbe(PROBE, app, db, cache);

    private MockHttpServletResponse call(String method, String path, String value) throws Exception {
        var req = new MockHttpServletRequest(method, path);
        if (value != null) req.addHeader("X-Passport-Probe", value);
        var res = new MockHttpServletResponse();
        var chain = new MockFilterChain();
        probe.doFilter(req,res,chain);
        if (res.getStatus()==200) assertSame(req,chain.getRequest());
        else assertNull(chain.getRequest());
        return res;
    }

    @Test void ordinaryRequestsAndWrongProofGetNoMetadata() throws Exception {
        assertNull(call("GET",URL,null).getHeader(RESULT));
        assertNull(call("GET",URL,"b".repeat(64)).getHeader(RESULT));
        assertNull(call("POST",URL,PROBE).getHeader(RESULT));
        assertNull(call("GET","/oauth2/jwks",PROBE).getHeader(RESULT));
        verifyNoInteractions(db,app,cache);
    }

    @Test void readinessRequiresBootAndDatabase() throws Exception {
        when(app.getReadinessState()).thenReturn(ReadinessState.REFUSING_TRAFFIC, ReadinessState.ACCEPTING_TRAFFIC);
        when(db.queryForObject("SELECT 1",Integer.class))
                .thenThrow(new DataAccessResourceFailureException("fixture")).thenReturn(0,1);
        for (int i=0;i<3;i++) assertEquals(503,call("GET",URL,PROBE).getStatus());
        var response=call("GET",URL,PROBE);
        String id=response.getHeader(RESULT);
        assertNotNull(id);
        assertNotEquals(PROBE,id);
        assertEquals("private, no-store",response.getHeader("Cache-Control"));
        assertEquals(id,call("GET",URL,PROBE).getHeader(RESULT));
    }

    @Test void onlyReadyAuthenticatedDiscoveryHasEnabledCacheCounters() throws Exception {
        when(app.getReadinessState()).thenReturn(ReadinessState.ACCEPTING_TRAFFIC);
        when(db.queryForObject("SELECT 1",Integer.class)).thenReturn(1);
        String counter = "X-Passport-Role-Cache";
        assertNull(call("GET", URL, PROBE).getHeader(counter));
        when(cache.enabled()).thenReturn(true);
        when(cache.statistics()).thenReturn("1,2,3,4,5");
        assertNull(call("GET", URL, null).getHeader(counter));
        assertNull(call("GET", URL, "b".repeat(64)).getHeader(counter));
        assertNull(call("GET", "/oauth2/jwks", PROBE).getHeader(counter));
        assertEquals("1,2,3,4,5", call("GET", URL, PROBE).getHeader(counter));
    }

    @Test void refusesMalformedProbe() {
        for (String input: List.of("", "probe", "x".repeat(64)))
            assertThrows(IllegalArgumentException.class, () -> new RolloutProbe(input, app, db, cache));
    }

    @Test void onlyPrimaryRunsBackgroundWork() {
        var runner=new ApplicationContextRunner().withUserConfiguration(PrimaryJobs.class);
        runner.run(ctx -> assertEquals(1,ctx.getBeansOfType(PrimaryJobs.class).size()));
        runner.withPropertyValues("passport.rollout.standby=true")
                .run(ctx -> assertTrue(ctx.getBeansOfType(PrimaryJobs.class).isEmpty()));
    }
}
