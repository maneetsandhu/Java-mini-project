package com.passwordmanager.storage;

import com.passwordmanager.model.Credential;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.ArrayList;
import java.util.List;

/**
 * Handles all file-based persistence for the password manager.
 *
 * File layout (relative to the working directory):
 *   data/master.hash     — SHA-256 hash of the master password (hex string)
 *   data/credentials.csv — One credential per line: website,username,BASE64(IV||ciphertext)
 */
public final class FileStorage {

    private static final Path DATA_DIR        = Paths.get("data");
    private static final Path MASTER_HASH_FILE = DATA_DIR.resolve("master.hash");
    private static final Path CREDENTIALS_FILE = DATA_DIR.resolve("credentials.csv");

    private FileStorage() { /* no instances */ }

    // -------------------------------------------------------------------------
    // Bootstrap
    // -------------------------------------------------------------------------

    /** Ensures the data directory exists. Call once at application startup. */
    public static void init() {
        try {
            Files.createDirectories(DATA_DIR);
        } catch (IOException e) {
            throw new RuntimeException("Cannot create data directory: " + DATA_DIR.toAbsolutePath(), e);
        }
    }

    // -------------------------------------------------------------------------
    // Master hash
    // -------------------------------------------------------------------------

    /** Returns {@code true} if a master hash file already exists. */
    public static boolean masterHashExists() {
        return Files.exists(MASTER_HASH_FILE);
    }

    /**
     * Persists the SHA-256 hex hash of the master password.
     *
     * @param hexHash 64-character hex string from {@code HashUtil.sha256()}
     */
    public static void saveMasterHash(String hexHash) {
        writeFile(MASTER_HASH_FILE, hexHash);
    }

    /** Reads and returns the stored master password hash. */
    public static String loadMasterHash() {
        return readFile(MASTER_HASH_FILE).trim();
    }

    // -------------------------------------------------------------------------
    // Credentials
    // -------------------------------------------------------------------------

    /**
     * Appends a single credential line to the credentials CSV file.
     *
     * @param credential the credential to store (password must already be encrypted)
     */
    public static void appendCredential(Credential credential) {
        try {
            Files.createDirectories(DATA_DIR);
            try (BufferedWriter writer = Files.newBufferedWriter(
                    CREDENTIALS_FILE, StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.APPEND)) {
                writer.write(credential.toCsvLine());
                writer.newLine();
            }
        } catch (IOException e) {
            throw new RuntimeException("Failed to save credential", e);
        }
    }

    /**
     * Loads all credentials from the CSV file.
     *
     * @return a mutable list of {@link Credential} objects; empty if no file exists
     */
    public static List<Credential> loadAllCredentials() {
        List<Credential> credentials = new ArrayList<>();
        if (!Files.exists(CREDENTIALS_FILE)) {
            return credentials;
        }
        try (BufferedReader reader = Files.newBufferedReader(CREDENTIALS_FILE, StandardCharsets.UTF_8)) {
            String line;
            while ((line = reader.readLine()) != null) {
                line = line.trim();
                if (!line.isEmpty()) {
                    try {
                        credentials.add(Credential.fromCsvLine(line));
                    } catch (IllegalArgumentException e) {
                        System.err.println("[WARN] Skipping malformed credential line: " + line);
                    }
                }
            }
        } catch (IOException e) {
            throw new RuntimeException("Failed to read credentials file", e);
        }
        return credentials;
    }

    /**
     * Overwrites the credentials file with the given list.
     * Used after a delete operation.
     *
     * @param credentials the updated list to persist
     */
    public static void saveAllCredentials(List<Credential> credentials) {
        try {
            Files.createDirectories(DATA_DIR);
            try (BufferedWriter writer = Files.newBufferedWriter(
                    CREDENTIALS_FILE, StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING)) {
                for (Credential c : credentials) {
                    writer.write(c.toCsvLine());
                    writer.newLine();
                }
            }
        } catch (IOException e) {
            throw new RuntimeException("Failed to save credentials", e);
        }
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private static void writeFile(Path path, String content) {
        try {
            Files.writeString(path, content, StandardCharsets.UTF_8,
                StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING);
        } catch (IOException e) {
            throw new RuntimeException("Failed to write file: " + path, e);
        }
    }

    private static String readFile(Path path) {
        try {
            return Files.readString(path, StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new RuntimeException("Failed to read file: " + path, e);
        }
    }
}
