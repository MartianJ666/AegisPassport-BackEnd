package io.aegis.passport.client;

import jakarta.servlet.http.Cookie;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.junit.jupiter.api.Assertions.*;

final class AuthorizationFlow {
    static MvcResult authorize(MockMvc mvc, String jwt, String client, String uri, String scope, String state)
            throws Exception {
        java.util.function.Supplier<MockHttpServletRequestBuilder> request = () -> get("/oauth2/authorize")
                .cookie(new Cookie("__Host-passport-token", jwt)).header("Accept","text/html")
                .queryParam("client_id",client).queryParam("redirect_uri",uri)
                .queryParam("response_type","code").queryParam("scope",scope).queryParam("state",state);
        var initial = mvc.perform(request.get()).andReturn();
        String location = initial.getResponse().getRedirectedUrl();
        assertNotNull(location);
        if (!location.contains("/oauth2/account-confirm?token=")) return initial;
        String token = location.substring(location.indexOf("?token=") + 7);
        var missing = mvc.perform(request.get().queryParam("aegis_account_confirmed","1")).andReturn();
        assertTrue(missing.getResponse().getRedirectedUrl().contains("invalid=1"));
        var result = mvc.perform(request.get().queryParam("aegis_account_confirmed","1")
                .queryParam("aegis_confirm_token",token)).andReturn();
        var replay = mvc.perform(request.get().queryParam("aegis_account_confirmed","1")
                .queryParam("aegis_confirm_token",token)).andReturn();
        assertTrue(replay.getResponse().getRedirectedUrl().contains("invalid=1"));
        return result;
    }
}
