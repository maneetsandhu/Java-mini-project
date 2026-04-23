package com.passwordmanager.manager;

import com.passwordmanager.crypto.EncryptionUtil;
import com.passwordmanager.generator.PasswordGenerator;
import com.passwordmanager.model.Credential;
import com.passwordmanager.storage.FileStorage;

import java.util.List;
import java.util.Scanner;

/**
 * Core CRUD operations on stored credentials.
 *
 * All passwords are AES-encrypted before being handed to {@link FileStorage}
 * and decrypted on-demand only during an authenticated session.
 */
public class PasswordManager {

    private final Scanner scanner;
    private final String  masterPassword; // plain-text, held in RAM only

    public PasswordManager(Scanner scanner, String masterPassword) {
        this.scanner        = scanner;
        this.masterPassword = masterPassword;
    }

    // -------------------------------------------------------------------------
    // Add
    // -------------------------------------------------------------------------

    /**
     * Prompts the user for website, username, and password, encrypts the
     * password with the session's master password, and persists the credential.
     */
    public void addCredential() {
        System.out.println("\n── Add Credential ─────────────────────");

        System.out.print("Website  : ");
        String website = scanner.nextLine().trim();

        System.out.print("Username : ");
        String username = scanner.nextLine().trim();

        System.out.print("Password (leave blank to generate one): ");
        String password = scanner.nextLine().trim();

        if (password.isEmpty()) {
            password = PasswordGenerator.generate();
            System.out.println("[✓] Generated password: " + password);
        }

        String encrypted  = EncryptionUtil.encrypt(password, masterPassword);
        Credential cred   = new Credential(website, username, encrypted);
        FileStorage.appendCredential(cred);

        System.out.println("[✓] Credential saved for: " + website + "\n");
    }

    // -------------------------------------------------------------------------
    // View
    // -------------------------------------------------------------------------

    /**
     * Loads all credentials, decrypts each password, and prints them in a
     * formatted table.
     */
    public void viewCredentials() {
        List<Credential> all = FileStorage.loadAllCredentials();

        System.out.println("\n── Stored Credentials ──────────────────");
        if (all.isEmpty()) {
            System.out.println("  No credentials stored yet.\n");
            return;
        }

        System.out.printf("%-5s %-25s %-25s %-30s%n", "#", "Website", "Username", "Password");
        System.out.println("─".repeat(90));

        for (int i = 0; i < all.size(); i++) {
            Credential c = all.get(i);
            String plain;
            try {
                plain = EncryptionUtil.decrypt(c.getEncryptedPassword(), masterPassword);
            } catch (RuntimeException e) {
                plain = "[decryption error]";
            }
            System.out.printf("%-5d %-25s %-25s %-30s%n",
                i + 1, c.getWebsite(), c.getUsername(), plain);
        }
        System.out.println();
    }

    // -------------------------------------------------------------------------
    // Delete
    // -------------------------------------------------------------------------

    /**
     * Displays all credentials and lets the user choose one to delete by index.
     */
    public void deleteCredential() {
        List<Credential> all = FileStorage.loadAllCredentials();

        System.out.println("\n── Delete Credential ───────────────────");
        if (all.isEmpty()) {
            System.out.println("  No credentials to delete.\n");
            return;
        }

        for (int i = 0; i < all.size(); i++) {
            System.out.printf("  [%d] %s — %s%n",
                i + 1, all.get(i).getWebsite(), all.get(i).getUsername());
        }

        System.out.print("\nEnter number to delete (0 to cancel): ");
        int choice = readInt();

        if (choice == 0) {
            System.out.println("  Cancelled.\n");
            return;
        }
        if (choice < 1 || choice > all.size()) {
            System.out.println("[!] Invalid selection.\n");
            return;
        }

        Credential removed = all.remove(choice - 1);
        FileStorage.saveAllCredentials(all);
        System.out.println("[✓] Deleted credential for: " + removed.getWebsite() + "\n");
    }

    // -------------------------------------------------------------------------
    // Generate
    // -------------------------------------------------------------------------

    /**
     * Generates and displays a strong random password. Optionally prompts the
     * user to immediately save it as a new credential.
     */
    public void generatePassword() {
        System.out.println("\n── Generate Password ───────────────────");
        System.out.print("Desired length (press Enter for default 16): ");
        String input = scanner.nextLine().trim();

        int length = 16;
        if (!input.isEmpty()) {
            try {
                length = Integer.parseInt(input);
            } catch (NumberFormatException e) {
                System.out.println("[!] Invalid length. Using default (16).");
            }
        }

        String password;
        try {
            password = PasswordGenerator.generate(length);
        } catch (IllegalArgumentException e) {
            System.out.println("[!] " + e.getMessage());
            return;
        }

        System.out.println("\n  Generated: " + password);
        System.out.print("\nSave this as a new credential? (y/n): ");
        String response = scanner.nextLine().trim().toLowerCase();

        if (response.equals("y")) {
            System.out.print("Website  : ");
            String website  = scanner.nextLine().trim();
            System.out.print("Username : ");
            String username = scanner.nextLine().trim();

            String encrypted = EncryptionUtil.encrypt(password, masterPassword);
            FileStorage.appendCredential(new Credential(website, username, encrypted));
            System.out.println("[✓] Credential saved for: " + website + "\n");
        } else {
            System.out.println("  Password not saved.\n");
        }
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private int readInt() {
        try {
            return Integer.parseInt(scanner.nextLine().trim());
        } catch (NumberFormatException e) {
            return -1;
        }
    }
}
