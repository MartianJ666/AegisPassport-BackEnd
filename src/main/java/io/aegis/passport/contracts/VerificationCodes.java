package io.aegis.passport.contracts;

@FunctionalInterface
public interface VerificationCodes {
    boolean verify(String email, String code);
}
