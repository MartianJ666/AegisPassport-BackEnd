package io.aegis.passport.user;

import io.aegis.passport.user.entity.User;

/** Capture the currently trusted channel before account details are changed. */
public interface AccountNotifications {
    void notifyTrusted(User user, String kind);
    void notifyAccount(long id, String kind);
    record PasswordReset(Long id) {}
}
