package io.aegis.passport.contracts;

/** Latest outstanding offline token expiration for a member. */
@FunctionalInterface
public interface IssuedTokenDeadline {
    long waitUntil(Long uid);
}
