package io.aegis.passport.contracts;

@FunctionalInterface
public interface EnrollmentStatus {
    boolean enrolled(long userId);
}
