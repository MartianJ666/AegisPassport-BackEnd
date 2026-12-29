package io.aegis.passport.contracts;

/** Authenticated Passport identity visible to audit, policy and account workflows. */
public interface Actor {
    Long getId();
    String getUsername();
}
