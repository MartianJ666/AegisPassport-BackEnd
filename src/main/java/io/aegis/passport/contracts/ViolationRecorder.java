package io.aegis.passport.contracts;

/** Notify the account owner of authenticated permission denials. */
@FunctionalInterface
public interface ViolationRecorder {
    void recordViolation(Long id, String username, String path, String method, String ip);
}
