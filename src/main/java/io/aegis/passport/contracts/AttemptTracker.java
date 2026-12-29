package io.aegis.passport.contracts;

public interface AttemptTracker {
    boolean isLocked(String key);
    void loginFailed(String key);
    void loginSucceeded(String key);
}
