package io.aegis.passport.oauth;

import io.aegis.passport.audit.AuditLogService;
import io.aegis.passport.client.OAuthClientRepository;
import io.aegis.passport.client.entity.OAuthClient;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

/**
 * Delegating {@link OAuth2AuthorizationService} that records an audit entry every
 * time an authorization code is issued — i.e. a user authorized a login to a
 * connected app. Covers both the consent-submission path and the silent re-login
 * path (existing consent). Grants and lifecycle events share a database transaction.
 */
public class AuditedOAuth2AuthorizationService implements OAuth2AuthorizationService, io.aegis.passport.contracts.OAuthGrantRevocation {

    private final OAuthGrantStore delegate;
    private final AuditLogService auditLogService;
    private final OAuthClientRepository clientRepo;
    private final OAuthGrantGuard guard;

    public AuditedOAuth2AuthorizationService(OAuthGrantStore delegate,
                                             AuditLogService auditLogService,
                                             OAuthClientRepository clientRepo,
                                             OAuthGrantGuard guard) {
        this.delegate = delegate;
        this.auditLogService = auditLogService;
        this.clientRepo = clientRepo;
        this.guard = guard;
    }

    @Override
    public void save(OAuth2Authorization authorization) {
        var newCode = authorization.getToken(OAuth2AuthorizationCode.class);
        boolean issuingCode = newCode != null && !newCode.isInvalidated() && authorization.getAccessToken() == null;
        var request = currentRequest();
        String sid = request == null ? null : io.aegis.passport.session.SessionService.sessionId(request);
        boolean interactive = issuingCode || newCode == null && authorization.getAccessToken() == null
                && !org.springframework.security.oauth2.core.AuthorizationGrantType.CLIENT_CREDENTIALS.equals(
                        authorization.getAuthorizationGrantType());
        try {
            guard.store(authorization, interactive, sid, () -> delegate.save(authorization));
        } catch (org.springframework.security.oauth2.core.OAuth2AuthenticationException ex) {
            if (!interactive) throw ex;
            // SAS expects a request-specific exception. Redirect only to the URI
            // from the authorization request it already validated.
            var original = authorization.<org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest>
                    getAttribute(org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest.class.getName());
            org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationToken failed = null;
            if (original != null) {
                org.springframework.security.core.Authentication principal = authorization.getAttribute(java.security.Principal.class.getName());
                if (principal == null) principal = new org.springframework.security.authentication.UsernamePasswordAuthenticationToken(
                        authorization.getPrincipalName(), null);
                failed = new org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationToken(
                        original.getAuthorizationUri(), original.getClientId(), principal,
                        original.getRedirectUri(), original.getState(), original.getScopes(), original.getAdditionalParameters());
            }
            throw new org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationException(
                    ex.getError(), failed);
        }
        // A fresh (non-invalidated) authorization code with no access token yet is
        // the code-issuance moment. The later token exchange re-saves with the code
        // invalidated + an access token, which is not audited here.
        OAuth2Authorization.Token<OAuth2AuthorizationCode> codeToken =
                authorization.getToken(OAuth2AuthorizationCode.class);
        if (codeToken != null && !codeToken.isInvalidated()
                && authorization.getToken(OAuth2AccessToken.class) == null) {
            auditCodeIssued(authorization);
        }
    }

    private void auditCodeIssued(OAuth2Authorization authorization) {
        try {
            String clientId = null;
            String clientName = null;
            try {
                Long dbId = Long.parseLong(authorization.getRegisteredClientId());
                OAuthClient c = clientRepo.findById(dbId).orElse(null);
                if (c != null) {
                    clientId = c.getClientId();
                    clientName = c.getClientName();
                }
            } catch (NumberFormatException ignored) {
                // registeredClientId is not a numeric DB id — fall through
            }
            HttpServletRequest req = currentRequest();
            String ip = req != null ? extractIp(req) : null;
            String path = req != null ? req.getRequestURI() : null;
            String ua = req != null ? req.getHeader("User-Agent") : null;
            StringBuilder desc = new StringBuilder("授权登录应用");
            if (clientName != null && !clientName.isBlank()) {
                desc.append("：").append(clientName);
            }
            if (clientId != null) {
                desc.append("(").append(clientId).append(")");
            }
            auditLogService.recordAsync("oauth", "AUTHORIZE", desc.toString(),
                    authorization.getPrincipalName(), clientId, ip, path,
                    "AUTHORIZE", true, null, 0L, null, ua);
        } catch (Exception e) {
            // best-effort — an audit hiccup must never break the authorize flow
        }
    }

    private HttpServletRequest currentRequest() {
        var attrs = RequestContextHolder.getRequestAttributes();
        if (attrs instanceof ServletRequestAttributes sra) {
            return sra.getRequest();
        }
        return null;
    }

    private String extractIp(HttpServletRequest req) {
        String xff = req.getHeader("X-Forwarded-For");
        if (xff != null && !xff.isBlank()) {
            return xff.split(",")[0].trim();
        }
        return req.getRemoteAddr();
    }

    @Override
    public void remove(OAuth2Authorization authorization) {
        delegate.remove(authorization);
    }

    @Override
    public int revokeBySession(String sessionId) {
        return delegate.revokeBySession(sessionId);
    }

    @Override
    public int revokeAllExceptSession(String currentSessionId) {
        return delegate.revokeAllExceptSession(currentSessionId);
    }

    @Override
    public OAuth2Authorization findById(String id) {
        return current(delegate.findById(id));
    }

    @Override
    public OAuth2Authorization findByToken(String token, OAuth2TokenType tokenType) {
        return current(delegate.findByToken(token, tokenType));
    }

    private OAuth2Authorization current(OAuth2Authorization authorization) {
        if (authorization == null) return null;
        if (!guard.current(authorization)) {
            remove(authorization);
            return null;
        }
        return authorization;
    }

    @Override
    public int revokeByPrincipal(String username, String clientId) {
        if (clientId == null) return delegate.revokeByPrincipal(username, null);
        return clientRepo.findByClientId(clientId)
                .map(c -> delegate.revokeByPrincipal(username, c.getId())).orElse(0);
    }

    @org.springframework.context.event.EventListener
    public void revokeDeviceGrants(io.aegis.passport.session.SessionService.RevokedSessions event) {
        for (String id : event.sessionIds()) revokeBySession(id);
    }
}
