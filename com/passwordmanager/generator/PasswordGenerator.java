package com.passwordmanager.generator;

import java.security.SecureRandom;

/**
 * Generates cryptographically strong random passwords using {@link SecureRandom}.
 *
 * Default composition:
 *   - Uppercase letters  A–Z
 *   - Lowercase letters  a–z
 *   - Digits             0–9
 *   - Special characters !@#$%^&*()-_=+[]{}|;:,.<>?
 *
 * The generator guarantees at least one character from each group,
 * then fills the remainder randomly and shuffles the result.
 */
public final class PasswordGenerator {

    private static final String UPPER   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private static final String LOWER   = "abcdefghijklmnopqrstuvwxyz";
    private static final String DIGITS  = "0123456789";
    private static final String SPECIAL = "!@#$%^&*()-_=+[]{}|;:,.<>?";
    private static final String ALL     = UPPER + LOWER + DIGITS + SPECIAL;

    private static final int DEFAULT_LENGTH = 16;

    private PasswordGenerator() { /* no instances */ }

    /**
     * Generates a random password of the default length (16 characters).
     */
    public static String generate() {
        return generate(DEFAULT_LENGTH);
    }

    /**
     * Generates a random password of the given length (minimum 8 characters).
     *
     * @param length desired password length
     * @return the generated password
     * @throws IllegalArgumentException if length is less than 8
     */
    public static String generate(int length) {
        if (length < 8) {
            throw new IllegalArgumentException("Password length must be at least 8.");
        }

        SecureRandom rng = new SecureRandom();
        char[] password  = new char[length];

        // Guarantee one character from each required group (positions 0–3)
        password[0] = UPPER  .charAt(rng.nextInt(UPPER  .length()));
        password[1] = LOWER  .charAt(rng.nextInt(LOWER  .length()));
        password[2] = DIGITS .charAt(rng.nextInt(DIGITS .length()));
        password[3] = SPECIAL.charAt(rng.nextInt(SPECIAL.length()));

        // Fill the rest from the combined alphabet
        for (int i = 4; i < length; i++) {
            password[i] = ALL.charAt(rng.nextInt(ALL.length()));
        }

        // Fisher-Yates shuffle so mandatory characters aren't always at the front
        for (int i = length - 1; i > 0; i--) {
            int j = rng.nextInt(i + 1);
            char tmp    = password[i];
            password[i] = password[j];
            password[j] = tmp;
        }

        return new String(password);
    }
}
