package io.aegis.passport.oauth;

import io.aegis.passport.security.PassportUserPrincipal;
import io.aegis.passport.user.UserRepository;
import java.security.Principal;
import java.time.Instant;
import java.util.*;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.oauth2.core.*;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.stereotype.Component;
import tools.jackson.databind.ObjectMapper;

/**
 * Explicit schema for the grant types issued by Passport. No Java object
 * deserialization, class names from storage, servlet state or login credentials.
 */
@Component
@RequiredArgsConstructor
class GrantCodec {
    static final String REVISION = GrantCodec.class.getName() + ".revision";
    static final String DEVICE = GrantCodec.class.getName() + ".device";
    private static final String REQUEST = OAuth2AuthorizationRequest.class.getName();
    private static final String PRINCIPAL = Principal.class.getName();
    private static final ObjectMapper JSON = new ObjectMapper();
    private final GrantProtection protection;
    private final RegisteredClientRepository clients;
    private final UserRepository users;

    record Person(long uid, long version, String credentialTag, String authenticatedAt, List<String> authorities) {}
    record Request(String url, String client, String callback, Set<String> scopes, String state,
                   Map<String,Object> parameters, String requestUri) {}
    record Grant(String name, String type, Set<String> scopes, Person person, String device,
                 String state, Request request, Token code, Token access, Token refresh, Token idToken) {}

    record Token(String value, String issued, String expires, boolean invalid, Map<String,Object> claims,
                 Set<String> scopes, String type) {
        static Token capture(OAuth2Authorization.Token<?> wrapper) {
            if (wrapper == null) return null;
            var token = wrapper.getToken();
            Map<String,Object> fields = new LinkedHashMap<>();
            if (wrapper.getClaims() != null) fields.putAll(wrapper.getClaims());
            if (token instanceof OidcIdToken id) fields.putAll(id.getClaims());
            fields.replaceAll((k,v) -> v instanceof Instant time ? time.toString() : v);
            return new Token(token.getTokenValue(), token.getIssuedAt().toString(),
                    token.getExpiresAt().toString(), wrapper.isInvalidated(), fields,
                    token instanceof OAuth2AccessToken t ? t.getScopes() : null,
                    token instanceof OAuth2AccessToken t ? t.getTokenType().getValue() : null);
        }

        void restore(OAuth2Authorization.Builder builder, String kind) {
            Instant start = Instant.parse(issued), end = Instant.parse(expires);
            for (var name : List.of("iat","exp","nbf","auth_time")) {
                if (claims.get(name) instanceof String iso) claims.put(name, Instant.parse(iso));
            }
            OAuth2Token token = switch (kind) {
                case "code" -> new OAuth2AuthorizationCode(value, start, end);
                case "access" -> new OAuth2AccessToken("DPoP".equalsIgnoreCase(type)
                        ? OAuth2AccessToken.TokenType.DPOP : OAuth2AccessToken.TokenType.BEARER,
                        value, start, end, scopes);
                case "refresh" -> new OAuth2RefreshToken(value, start, end);
                case "id" -> new OidcIdToken(value, start, end, claims);
                default -> throw new IllegalStateException("Unsupported grant token");
            };
            builder.token(token, m -> {
                m.put(OAuth2Authorization.Token.INVALIDATED_METADATA_NAME, invalid);
                if (!claims.isEmpty()) m.put(OAuth2Authorization.Token.CLAIMS_METADATA_NAME, claims);
            });
        }
    }

    Grant capture(OAuth2Authorization auth, String device) {
        Person person = null;
        if (!AuthorizationGrantType.CLIENT_CREDENTIALS.equals(auth.getAuthorizationGrantType())) {
            Authentication login = auth.getAttribute(PRINCIPAL);
            var principal = (PassportUserPrincipal) login.getPrincipal();
            String time = principal.getAuthorities().stream().filter(FactorGrantedAuthority.class::isInstance)
                    .map(FactorGrantedAuthority.class::cast).findFirst().orElseThrow().getIssuedAt().toString();
            var authorities = principal.getAuthorities().stream().filter(a -> !(a instanceof FactorGrantedAuthority))
                    .map(GrantedAuthority::getAuthority).toList();
            person = new Person(principal.getId(), principal.getAccessVersion(),
                    protection.tag("credentials", principal.getPassword()), time, authorities);
        }
        OAuth2AuthorizationRequest original = auth.getAttribute(REQUEST);
        Request request = original == null ? null : new Request(original.getAuthorizationUri(),
                original.getClientId(), original.getRedirectUri(), original.getScopes(), original.getState(),
                original.getAdditionalParameters(), original.getAuthorizationRequestUri());
        return new Grant(auth.getPrincipalName(), auth.getAuthorizationGrantType().getValue(),
                auth.getAuthorizedScopes(), person, device, auth.getAttribute("state"), request,
                Token.capture(auth.getToken(OAuth2AuthorizationCode.class)), Token.capture(auth.getAccessToken()),
                Token.capture(auth.getRefreshToken()), Token.capture(auth.getToken(OidcIdToken.class)));
    }

    byte[] seal(Grant grant, String binding) {
        byte[] encoded;
        try {
            encoded = JSON.writeValueAsBytes(grant);
        } catch (RuntimeException e) {
            throw new IllegalStateException("Cannot encode OAuth grant");
        }
        return protection.encrypt(binding, encoded);
    }

    OAuth2Authorization restore(String id, long revision, long registeredId, String binding, byte[] payload) {
        byte[] encoded = protection.decrypt(binding, payload);
        Grant grant;
        try {
            grant = JSON.readValue(encoded, Grant.class);
        } catch (RuntimeException e) {
            throw new IllegalStateException("Invalid OAuth grant data");
        } finally {
            Arrays.fill(encoded, (byte) 0);
        }
        var client = clients.findById(Long.toString(registeredId));
        if (client == null || !client.getScopes().containsAll(grant.scopes())
                || !client.getAuthorizationGrantTypes().contains(new AuthorizationGrantType(grant.type()))) return null;
        var builder = OAuth2Authorization.withRegisteredClient(client).id(id).principalName(grant.name())
                .authorizationGrantType(new AuthorizationGrantType(grant.type())).authorizedScopes(grant.scopes())
                .attribute(REVISION, revision);
        var person = grant.person();
        if (person != null) {
            var user = users.findById(person.uid()).orElse(null);
            if (user == null || !user.getUsername().equals(grant.name()) || user.getAccessVersion() != person.version()
                    || !Objects.equals(protection.tag("credentials", user.getPassword()), person.credentialTag())) return null;
            var principal = new PassportUserPrincipal(user, List.of(), person.authorities(),
                    Instant.parse(person.authenticatedAt()));
            builder.attribute(PRINCIPAL, UsernamePasswordAuthenticationToken.authenticated(
                    principal, null, principal.getAuthorities()));
        }
        if (grant.device() != null) builder.attribute(DEVICE, grant.device());
        if (grant.state() != null) builder.attribute("state", grant.state());
        var request = grant.request();
        if (request != null) {
            if (!client.getClientId().equals(request.client())) return null;
            builder.attribute(REQUEST, OAuth2AuthorizationRequest.authorizationCode()
                    .authorizationUri(request.url()).clientId(request.client()).redirectUri(request.callback())
                    .scopes(request.scopes()).state(request.state()).additionalParameters(request.parameters())
                    .authorizationRequestUri(request.requestUri()).build());
        }
        if (grant.code() != null) grant.code().restore(builder, "code");
        if (grant.access() != null) grant.access().restore(builder, "access");
        if (grant.refresh() != null) grant.refresh().restore(builder, "refresh");
        if (grant.idToken() != null) grant.idToken().restore(builder, "id");
        return builder.build();
    }
}
