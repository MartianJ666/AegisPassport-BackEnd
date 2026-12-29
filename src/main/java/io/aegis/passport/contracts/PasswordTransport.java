package io.aegis.passport.contracts;

/** Two compatibility modes of the existing browser password envelope. */
public interface PasswordTransport {
    String decrypt(String ciphertext);
    String decryptStrict(String ciphertext);
}
