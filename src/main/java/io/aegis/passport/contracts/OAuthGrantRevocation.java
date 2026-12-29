package io.aegis.passport.contracts;

/** Revoke credentials synchronously with the originating account/session transaction. */
public interface OAuthGrantRevocation {
    int revokeBySession(String sessionId);
    int revokeByPrincipal(String username, String clientId);
    int revokeAllExceptSession(String currentSessionId);
}
