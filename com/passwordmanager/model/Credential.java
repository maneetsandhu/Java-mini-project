package com.passwordmanager.model;

/**
 * Represents a single stored credential entry.
 * The password field holds the AES-encrypted, Base64-encoded value.
 */
public class Credential {

    private final String website;
    private final String username;
    private final String encryptedPassword; // AES-encrypted, Base64-encoded

    public Credential(String website, String username, String encryptedPassword) {
        this.website = website;
        this.username = username;
        this.encryptedPassword = encryptedPassword;
    }

    public String getWebsite()           { return website; }
    public String getUsername()          { return username; }
    public String getEncryptedPassword() { return encryptedPassword; }

    /**
     * Serialises the credential to the CSV storage format:
     * {@code website,username,AES_ENCRYPTED_PASSWORD}
     */
    public String toCsvLine() {
        return website + "," + username + "," + encryptedPassword;
    }

    /**
     * Reconstructs a Credential from a CSV line.
     * Expected format: {@code website,username,AES_ENCRYPTED_PASSWORD}
     */
    public static Credential fromCsvLine(String line) {
        // Split on first two commas only (password may never contain a comma,
        // but being defensive with a limit of 3 safeguards the website field).
        String[] parts = line.split(",", 3);
        if (parts.length != 3) {
            throw new IllegalArgumentException("Invalid credential line: " + line);
        }
        return new Credential(parts[0].trim(), parts[1].trim(), parts[2].trim());
    }

    @Override
    public String toString() {
        return "Credential{website='" + website + "', username='" + username + "'}";
    }
}
