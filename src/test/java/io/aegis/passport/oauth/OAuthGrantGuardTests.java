package io.aegis.passport.oauth;

import static org.mockito.Mockito.*;
import static org.junit.jupiter.api.Assertions.*;
import java.time.Instant;
import java.util.Optional;
import io.aegis.passport.audit.AuditLogService;
import io.aegis.passport.client.OAuthClientRepository;
import io.aegis.passport.client.entity.OAuthClient;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.security.oauth2.core.*;
import org.springframework.security.oauth2.server.authorization.*;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;

class OAuthGrantGuardTests {
    private final OAuthGrantStore delegate = mock(OAuthGrantStore.class);
    private final OAuthClientRepository clients = mock(OAuthClientRepository.class);
    private final io.aegis.passport.user.UserRepository users = mock(io.aegis.passport.user.UserRepository.class);
    private final io.aegis.passport.security.SessionProofs proofs = mock(io.aegis.passport.security.SessionProofs.class);
    private final io.aegis.passport.user.entity.User subject = io.aegis.passport.user.entity.User.builder()
            .id(23L).username("confirmed-switch-user").password("fixture").build();
    private final AuditedOAuth2AuthorizationService service = new AuditedOAuth2AuthorizationService(
            delegate, mock(AuditLogService.class), clients,
            new OAuthGrantGuard(users, clients, proofs, mock(org.springframework.jdbc.core.JdbcTemplate.class)));

    @org.junit.jupiter.api.BeforeEach
    void bindPrincipal() {
        when(users.findById(23L)).thenReturn(Optional.of(subject));
        when(users.lockById(23L)).thenReturn(Optional.of(subject));
        when(clients.findById(7L)).thenReturn(Optional.of(OAuthClient.builder().clientId("fixture-client").build()));
    }

    private OAuth2Authorization authorization(boolean code) {
        var client=RegisteredClient.withId("7").clientId("fixture-client")
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("https://client.example.test/callback").build();
        var builder=OAuth2Authorization.withRegisteredClient(client).principalName("confirmed-switch-user")
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE);
        var principal = new io.aegis.passport.security.PassportUserPrincipal(subject, java.util.Set.of("user"), java.util.Set.of());
        builder.attribute(java.security.Principal.class.getName(),
                org.springframework.security.authentication.UsernamePasswordAuthenticationToken.authenticated(
                        principal, null, principal.getAuthorities()));
        builder.attribute(org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest.class.getName(),
                org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest.authorizationCode()
                        .authorizationUri("https://issuer.example.test/oauth2/authorize").clientId("fixture-client")
                        .redirectUri("https://client.example.test/callback").state("confirmed state").scope("openid").build());
        if(code) builder.token(new OAuth2AuthorizationCode("test-code",Instant.now(),Instant.now().plusSeconds(60)));
        return builder.build();
    }
    @Test void bothPendingConsentAndCodeRequireCurrentAccess() {
        service.save(authorization(false));
        service.save(authorization(true));
        verify(delegate,times(2)).save(any());
        subject.setEnabled(false);
        assertThrows(OAuth2AuthenticationException.class, () -> service.save(authorization(false)));
        assertThrows(OAuth2AuthenticationException.class, () -> service.save(authorization(true)));
        verifyNoMoreInteractions(delegate);
    }

    @Test void anUnverifiedSessionCannotReceiveACode(){
        when(proofs.needsSecondFactor(23L,null)).thenReturn(true);
        var error=assertThrows(OAuth2AuthenticationException.class,()->service.save(authorization(true)));
        assertEquals("access_denied",error.getError().getErrorCode());
        verifyNoInteractions(delegate);
    }
    @Test void stableIdentityAndVersionAreCheckedBeforeIssuance(){
        var grant=authorization(true);
        subject.setId(24L);
        assertThrows(OAuth2AuthenticationException.class,()->service.save(grant));
        subject.setId(23L);
        subject.setAccessVersion(2L);
        assertThrows(OAuth2AuthenticationException.class,()->service.save(grant));
        verifyNoInteractions(delegate);
    }
    @Test void passwordChangeOrDisabledClientPreventsIssuance() {
        var grant = authorization(true);
        subject.setPassword("updated-fixture");
        assertThrows(OAuth2AuthenticationException.class, () -> service.save(grant));
        subject.setPassword("fixture");
        when(clients.findById(7L)).thenReturn(Optional.of(
                OAuthClient.builder().clientId("fixture-client").enabled(false).build()));
        assertThrows(OAuth2AuthenticationException.class, () -> service.save(grant));
        verifyNoInteractions(delegate);
    }

    @Test void refreshKeepsOriginalAssuranceButRechecksPolicyAndAccountVersion(){
        var initial=authorization(true);
        var token=new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER,"synthetic",
                Instant.now(),Instant.now().plusSeconds(60));
        var refreshed=OAuth2Authorization.from(initial).accessToken(token).build();
        service.save(initial);
        when(proofs.needsSecondFactor(23L,null)).thenReturn(true);
        service.save(refreshed);
        verify(delegate).save(refreshed);
        subject.setAccessVersion(2L);
        var error=assertThrows(OAuth2AuthenticationException.class,()->service.save(refreshed));
        assertEquals("invalid_grant",error.getError().getErrorCode());
        when(delegate.findById(refreshed.getId())).thenReturn(refreshed);
        assertNull(service.findById(refreshed.getId()));
        verify(delegate).remove(refreshed);
    }
    @ParameterizedTest
    @ValueSource(strings={"GET","POST"})
    void realEndpointReturnsOauthErrorInsteadOfClassCast500(String method) throws Exception {
        when(clients.findById(7L)).thenReturn(Optional.of(OAuthClient.builder().clientId("fixture-client").build()));
        when(proofs.needsSecondFactor(23L,null)).thenReturn(true);
        var filter=new org.springframework.security.oauth2.server.authorization.web.OAuth2AuthorizationEndpointFilter(
                authentication -> {service.save(authorization(true));return authentication;});
        filter.setAuthenticationConverter(request -> new org.springframework.security.authentication.UsernamePasswordAuthenticationToken("confirmed-switch-user",null));
        var request=new org.springframework.mock.web.MockHttpServletRequest(method,"/oauth2/authorize");
        request.setServletPath("/oauth2/authorize");request.addParameter("response_type","code");
        request.addParameter("redirect_uri","https://untrusted.example.invalid/callback");
        request.addParameter("state","untrusted state");
        var response=new org.springframework.mock.web.MockHttpServletResponse();
        filter.doFilter(request,response,new org.springframework.mock.web.MockFilterChain());
        assertEquals(302,response.getStatus());
        String location=response.getHeader("Location");
        assertTrue(location.startsWith("https://client.example.test/callback?"));
        assertTrue(location.contains("error=access_denied"));
        assertTrue(location.contains("state=confirmed%20state"));
        assertFalse(location.contains("untrusted.example.invalid"));
        assertFalse(location.contains("code="));
        verifyNoInteractions(delegate);
    }
}
