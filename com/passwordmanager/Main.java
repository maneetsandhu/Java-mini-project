package com.passwordmanager;

import com.passwordmanager.auth.AuthService;
import com.passwordmanager.manager.PasswordManager;
import com.passwordmanager.storage.FileStorage;

import java.util.Scanner;

/**
 * Entry point for the Secure Password Manager.
 *
 * Application flow
 * ─────────────────
 * 1. Initialise the data directory.
 * 2. First run  → register a master password (hash stored; plain text never saved).
 *    Subsequent → authenticate against the stored hash (lock-out after 3 fails).
 * 3. Present the main menu and dispatch user choices until logout/exit.
 */
public class Main {

    // Max failed login attempts before the vault is locked for this run
    private static final int MAX_LOGIN_ATTEMPTS = 3;

    public static void main(String[] args) {
        printBanner();
        FileStorage.init();

        try (Scanner scanner = new Scanner(System.in)) {
            AuthService    auth    = new AuthService(scanner);
            String         session;              // Master password held in RAM

            // ------------------------------------------------------------------
            // Authentication phase
            // ------------------------------------------------------------------
            if (!FileStorage.masterHashExists()) {
                session = auth.register();
            } else {
                session = auth.login(MAX_LOGIN_ATTEMPTS);
            }

            if (session == null) {
                // Lock-out: auth.login already printed the message
                System.exit(1);
            }

            // ------------------------------------------------------------------
            // Main menu loop
            // ------------------------------------------------------------------
            PasswordManager manager = new PasswordManager(scanner, session);
            boolean         running = true;

            while (running) {
                printMenu();
                System.out.print("Your choice: ");
                String input = scanner.nextLine().trim();

                switch (input) {
                    case "1" -> manager.addCredential();
                    case "2" -> manager.viewCredentials();
                    case "3" -> manager.deleteCredential();
                    case "4" -> manager.generatePassword();
                    case "5" -> {
                        System.out.println("\n[✓] Session ended. Goodbye!\n");
                        running = false;
                    }
                    default  -> System.out.println("[!] Invalid option. Please choose 1–5.\n");
                }
            }
        }
    }

    // -------------------------------------------------------------------------
    // UI helpers
    // -------------------------------------------------------------------------

    private static void printBanner() {
        System.out.println();
        System.out.println("╔══════════════════════════════════════════╗");
        System.out.println("║         SECURE PASSWORD MANAGER          ║");
        System.out.println("║        AES-256 + SHA-256 + PBKDF2        ║");
        System.out.println("╚══════════════════════════════════════════╝");
        System.out.println();
    }

    private static void printMenu() {
        System.out.println("╔══════════════════════════════╗");
        System.out.println("║          MAIN  MENU          ║");
        System.out.println("╠══════════════════════════════╣");
        System.out.println("║  1. Add credential           ║");
        System.out.println("║  2. View credentials         ║");
        System.out.println("║  3. Delete credential        ║");
        System.out.println("║  4. Generate password        ║");
        System.out.println("║  5. Logout / Exit            ║");
        System.out.println("╚══════════════════════════════╝");
    }
}
