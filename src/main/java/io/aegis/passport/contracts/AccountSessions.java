package io.aegis.passport.contracts;

public interface AccountSessions {
    String SESSION_ATTRIBUTE = "passport.session-id";
    int revokeOthers(Long userId, String sessionId, String reason, String actor);
    int revokeAccount(Long userId, String actor, String reason);
}
