package io.aegis.passport.contracts;

/** Maintain application account links in the caller's account transaction. */
public interface PrincipalLinks {
    void forget(String username);
    void rename(String previous, String replacement);
}
