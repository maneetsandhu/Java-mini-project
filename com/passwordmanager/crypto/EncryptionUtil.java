package com.passwordmanager.crypto;

import javax.crypto.*;
import javax.crypto.spec.*;
import java.security.*;
import java.security.spec.InvalidKeySpecException;
import java.util.Base64;

/**
 * AES/CBC/PKCS5Padding encryption and decryption utility.
 *
 * Key derivation: PBKDF2WithHmacSHA256
 *   - Salt  : static (embedded); sufficient for a single-user local vault.
 *   - Iter  : 310 000 (OWASP 2023 recommendation for PBKDF2-HMAC-SHA256)
 *   - KeyLen: 256-bit AES key
 *
 * Ciphertext format stored per credential:
 *   Base64( IV[16 bytes] || ciphertext )
 */
public final class EncryptionUtil {

    private static final String ALGORITHM    = "AES/CBC/PKCS5Padding";
    private static final String KEY_ALGO     = "PBKDF2WithHmacSHA256";
    private static final String KEY_SPEC     = "AES";
    private static final int    KEY_LENGTH   = 256;     // bits
    private static final int    ITERATIONS   = 310_000;
    private static final int    IV_LENGTH    = 16;      // bytes

    // A fixed salt — acceptable for a single-user local tool.
    // In a production system, store a unique random salt alongside the master hash.
    private static final byte[] SALT = new byte[]{
        0x4a, (byte)0x8f, 0x3c, (byte)0xe1, 0x72, (byte)0xb5, 0x19, (byte)0xd0,
        (byte)0xac, 0x55, (byte)0xfe, 0x02, 0x6b, (byte)0x94, 0x38, (byte)0x7d
    };

    private EncryptionUtil() { /* no instances */ }

    // -------------------------------------------------------------------------
    // Key derivation
    // -------------------------------------------------------------------------

    /**
     * Derives a 256-bit AES {@link SecretKey} from the master password using PBKDF2.
     *
     * @param masterPassword the user's master password (plain text)
     * @return derived {@link SecretKey}
     */
    public static SecretKey deriveKey(String masterPassword) {
        try {
            PBEKeySpec spec = new PBEKeySpec(
                masterPassword.toCharArray(), SALT, ITERATIONS, KEY_LENGTH);
            SecretKeyFactory factory = SecretKeyFactory.getInstance(KEY_ALGO);
            byte[] keyBytes = factory.generateSecret(spec).getEncoded();
            spec.clearPassword();
            return new SecretKeySpec(keyBytes, KEY_SPEC);
        } catch (NoSuchAlgorithmException | InvalidKeySpecException e) {
            throw new RuntimeException("Key derivation failed", e);
        }
    }

    // -------------------------------------------------------------------------
    // Encryption
    // -------------------------------------------------------------------------

    /**
     * Encrypts {@code plainText} with AES/CBC/PKCS5Padding and returns a
     * Base64-encoded string of the form {@code Base64(IV || ciphertext)}.
     *
     * @param plainText      the credential password in plain text
     * @param masterPassword used to derive the AES key via PBKDF2
     * @return Base64-encoded encrypted blob
     */
    public static String encrypt(String plainText, String masterPassword) {
        try {
            SecretKey key = deriveKey(masterPassword);

            // Generate a fresh random IV for each encryption
            byte[] iv = new byte[IV_LENGTH];
            SecureRandom rng = new SecureRandom();
            rng.nextBytes(iv);
            IvParameterSpec ivSpec = new IvParameterSpec(iv);

            Cipher cipher = Cipher.getInstance(ALGORITHM);
            cipher.init(Cipher.ENCRYPT_MODE, key, ivSpec);
            byte[] cipherBytes = cipher.doFinal(
                plainText.getBytes(java.nio.charset.StandardCharsets.UTF_8));

            // Prepend IV to ciphertext, then Base64-encode the whole blob
            byte[] combined = new byte[IV_LENGTH + cipherBytes.length];
            System.arraycopy(iv,          0, combined, 0,         IV_LENGTH);
            System.arraycopy(cipherBytes, 0, combined, IV_LENGTH, cipherBytes.length);

            return Base64.getEncoder().encodeToString(combined);

        } catch (NoSuchAlgorithmException | NoSuchPaddingException |
                 InvalidKeyException | InvalidAlgorithmParameterException |
                 IllegalBlockSizeException | BadPaddingException e) {
            throw new RuntimeException("Encryption failed", e);
        }
    }

    // -------------------------------------------------------------------------
    // Decryption
    // -------------------------------------------------------------------------

    /**
     * Decrypts a Base64-encoded blob produced by {@link #encrypt}.
     *
     * @param encryptedBase64 the stored encrypted value
     * @param masterPassword  the master password used during encryption
     * @return the original plain-text credential password
     */
    public static String decrypt(String encryptedBase64, String masterPassword) {
        try {
            byte[] combined  = Base64.getDecoder().decode(encryptedBase64);

            // Split IV and ciphertext
            byte[] iv          = new byte[IV_LENGTH];
            byte[] cipherBytes = new byte[combined.length - IV_LENGTH];
            System.arraycopy(combined, 0,         iv,          0, IV_LENGTH);
            System.arraycopy(combined, IV_LENGTH, cipherBytes, 0, cipherBytes.length);

            SecretKey    key     = deriveKey(masterPassword);
            IvParameterSpec ivSpec = new IvParameterSpec(iv);

            Cipher cipher = Cipher.getInstance(ALGORITHM);
            cipher.init(Cipher.DECRYPT_MODE, key, ivSpec);
            byte[] plainBytes = cipher.doFinal(cipherBytes);

            return new String(plainBytes, java.nio.charset.StandardCharsets.UTF_8);

        } catch (NoSuchAlgorithmException | NoSuchPaddingException |
                 InvalidKeyException | InvalidAlgorithmParameterException |
                 IllegalBlockSizeException | BadPaddingException e) {
            throw new RuntimeException("Decryption failed — wrong master password?", e);
        }
    }
}
