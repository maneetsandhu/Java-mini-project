package com.passwordmanager.auth;

import com.passwordmanager.crypto.HashUtil;
import com.passwordmanager.storage.FileStorage;

import java.util.Scanner;

/**
 * Handles master-password registration and login authentication.
 *
 * Security contract:
 *   - The plain-text master password is NEVER written to disk.
 *   - Only its SHA-256 hex hash is persisted in {@code data/master.hash}.
 */
public class AuthService {

    private final Scanner scanner;

    public AuthService(Scanner scanner) {
        this.scanner = scanner;
    }

    // -------------------------------------------------------------------------
    // First-time setup
    // -------------------------------------------------------------------------

    /**
     * Prompts the user to choose a master password and stores its hash.
     * The user must confirm the password to prevent typos.
     *
     * @return the confirmed master password (held in memory for the session)
     */
    public String register() {
        System.out.println("\n╔══════════════════════════════════════╗");
        System.out.println("║       FIRST-TIME SETUP               ║");
        System.out.println("╚══════════════════════════════════════╝");
        System.out.println("No master password found. Let's create one.\n");

        String password;
        String confirm;

        while (true) {
            System.out.print("Enter new master password : ");
            password = scanner.nextLine().trim();

            if (password.length() < 8) {
                System.out.println("[!] Password must be at least 8 characters. Try again.\n");
                continue;
            }

            System.out.print("Confirm master password   : ");
            confirm = scanner.nextLine().trim();

            if (!password.equals(confirm)) {
                System.out.println("[!] Passwords do not match. Try again.\n");
            } else {
                break;
            }
        }

        String hash = HashUtil.sha256(password);
        FileStorage.saveMasterHash(hash);

        System.out.println("\n[✓] Master password set successfully. Keep it safe!\n");
        return password;
    }

    // -------------------------------------------------------------------------
    // Login
    // -------------------------------------------------------------------------

    /**
     * Prompts the user for the master password and validates it against the
     * stored hash. Allows up to {@code maxAttempts} tries.
     *
     * @param maxAttempts number of attempts before locking out
     * @return the correct master password (held in memory for the session),
     *         or {@code null} if all attempts are exhausted
     */
    public String login(int maxAttempts) {
        System.out.println("\n╔══════════════════════════════════════╗");
        System.out.println("║           SECURE VAULT LOGIN         ║");
        System.out.println("╚══════════════════════════════════════╝");

        String storedHash = FileStorage.loadMasterHash();

        for (int attempt = 1; attempt <= maxAttempts; attempt++) {
            System.out.print("Master password (" + attempt + "/" + maxAttempts + ") : ");
            String input = scanner.nextLine().trim();
            String inputHash = HashUtil.sha256(input);

            if (inputHash.equals(storedHash)) {
                System.out.println("\n[✓] Access granted. Welcome back!\n");
                return input; // Return plain text for AES key derivation this session
            }

            int remaining = maxAttempts - attempt;
            if (remaining > 0) {
                System.out.println("[✗] Incorrect password. " + remaining + " attempt(s) remaining.\n");
            }
        }

        System.out.println("\n[✗] Too many failed attempts. Vault locked. Exiting.\n");
        return null;
    }
}
