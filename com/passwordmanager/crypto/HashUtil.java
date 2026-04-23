package com.passwordmanager.crypto;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/**
 * Utility class for one-way SHA-256 hashing.
 * Used exclusively for the master password; credentials are AES-encrypted, not hashed.
 */
public final class HashUtil {

    private HashUtil() { /* no instances */ }

    /**
     * Returns the lowercase hex-encoded SHA-256 hash of the given plain-text input.
     *
     * @param input the string to hash (e.g. the master password)
     * @return 64-character hex string
     */
    public static String sha256(String input) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hashBytes = digest.digest(input.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hashBytes); // Java 17+ HexFormat
        } catch (NoSuchAlgorithmException e) {
            // SHA-256 is mandated by the JVM spec; this should never happen.
            throw new RuntimeException("SHA-256 algorithm not available", e);
        }
    }
}
