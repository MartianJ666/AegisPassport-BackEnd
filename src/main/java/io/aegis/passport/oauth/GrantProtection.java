package io.aegis.passport.oauth;

import static java.nio.charset.StandardCharsets.UTF_8;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.sql.init.dependency.DependsOnDatabaseInitialization;
import org.springframework.jdbc.core.ConnectionCallback;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

/** A dedicated deployment key, never the JWT key or a provider's client secret. */
@Component
@DependsOnDatabaseInitialization
class GrantProtection {
    private static final SecureRandom RANDOM = new SecureRandom();
    private final SecretKeySpec encryption, index;

    GrantProtection(JdbcTemplate db, @Value("${passport.oauth.grants.key:}") String encoded) {
        byte[] master;
        if (encoded.isBlank() && Boolean.TRUE.equals(db.execute((ConnectionCallback<Boolean>) c ->
                c.getMetaData().getURL().startsWith("jdbc:h2:mem:")))) {
            // Only volatile, in-process test/dev databases may use an ephemeral key.
            master = new byte[32];
            RANDOM.nextBytes(master);
        } else {
            try {
                master = Base64.getDecoder().decode(encoded);
                if (master.length != 32) throw new IllegalArgumentException();
            } catch (IllegalArgumentException e) {
                throw new IllegalStateException("PASSPORT_OAUTH_GRANTS_KEY must encode 32 random bytes");
            }
        }
        var root = new SecretKeySpec(master, "HmacSHA256");
        Arrays.fill(master, (byte) 0);
        this.encryption = new SecretKeySpec(mac(root, "passport/oauth/v1/encryption"), "AES");
        this.index = new SecretKeySpec(mac(root, "passport/oauth/v1/index"), "HmacSHA256");
        // A wrong deployment key must fail startup, even before any grants are read.
        String check = tag("key", "passport/oauth/v1");
        db.update("""
            INSERT INTO oauth_grant_key(slot_id,key_tag) VALUES(1,?)
            ON DUPLICATE KEY UPDATE slot_id=1
            """, check);
        if (!check.equals(db.queryForObject("SELECT key_tag FROM oauth_grant_key WHERE slot_id=1", String.class))) {
            throw new IllegalStateException("OAuth grant key does not match this database");
        }
    }

    private static byte[] mac(SecretKeySpec key, String value) {
        try {
            Mac hmac = Mac.getInstance("HmacSHA256");
            hmac.init(key);
            return hmac.doFinal(value.getBytes(UTF_8));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("OAuth grant MAC unavailable");
        }
    }

    String tag(String purpose, String value) {
        return value == null ? null : HexFormat.of().formatHex(mac(index, purpose + "\0" + value));
    }

    private Cipher cipher(int mode, byte[] nonce, String binding) throws GeneralSecurityException {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(mode, encryption, new GCMParameterSpec(128, nonce));
        c.updateAAD(("passport/oauth/v1/" + binding).getBytes(UTF_8));
        return c;
    }

    byte[] encrypt(String binding, byte[] input) {
        byte[] nonce = new byte[12];
        RANDOM.nextBytes(nonce);
        try {
            byte[] ciphertext = cipher(Cipher.ENCRYPT_MODE, nonce, binding).doFinal(input);
            return ByteBuffer.allocate(12 + ciphertext.length).put(nonce).put(ciphertext).array();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Cannot encrypt OAuth grant");
        } finally {
            Arrays.fill(input, (byte) 0);
        }
    }

    byte[] decrypt(String binding, byte[] payload) {
        if (payload.length < 28) throw new IllegalStateException("Invalid OAuth grant envelope");
        try {
            return cipher(Cipher.DECRYPT_MODE, Arrays.copyOf(payload, 12), binding)
                    .doFinal(payload, 12, payload.length - 12);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Invalid OAuth grant envelope");
        }
    }
}
