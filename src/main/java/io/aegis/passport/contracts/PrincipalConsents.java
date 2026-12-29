package io.aegis.passport.contracts;

/** Synchronize consent keys inside the principal mutation transaction. */
public interface PrincipalConsents {
    void forget(String username);
    void rename(String previous, String replacement);
}
