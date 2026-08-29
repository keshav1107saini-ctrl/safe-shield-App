package com.example.safeshield.security;

import android.content.SharedPreferences;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.spec.InvalidKeySpecException;
import java.util.Arrays;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/**
 * Manages SafeShield App Password Protection.
 *
 * Security guarantees:
 * - Password hashed with PBKDF2+HMAC-SHA256, 100,000 iterations, 16-byte random salt.
 * - Stored strictly as "hex(salt):hex(hash)" in SharedPreferences — NEVER plaintext.
 * - Comparison uses MessageDigest.isEqual() for constant-time evaluation.
 * - Plaintext password is NEVER stored, logged, or printed.
 * - In-memory session flag (isAppUnlocked) ensures the password is only requested
 *   on app launch / process start and not repeatedly across internal navigation.
 */
public class AppPasswordManager {

    public static final String PREFS_NAME = "safeshield_app_auth";
    public static final String KEY_PASSWORD_HASH = "app_password_hash";

    // PBKDF2 Parameters
    private static final int PBKDF2_ITERATIONS = 100_000;
    private static final int HASH_BITS = 256;
    private static final int SALT_BYTES = 16;
    private static final String PBKDF2_ALGORITHM = "PBKDF2WithHmacSHA256";

    // In-memory unlock state for the current app session/process
    private static volatile boolean isAppUnlocked = false;

    /**
     * Checks if an app password has already been created.
     */
    public static boolean hasPassword(SharedPreferences prefs) {
        if (prefs == null) return false;
        String stored = prefs.getString(KEY_PASSWORD_HASH, null);
        return stored != null && stored.contains(":");
    }

    /**
     * Hashes and securely stores the app password.
     * Plaintext password is never stored or logged.
     *
     * @param prefs SharedPreferences instance (safeshield_app_auth)
     * @param rawPassword The password entered by the user
     * @return true if stored successfully, false if password is empty/null or hashing failed
     */
    public static boolean setPassword(SharedPreferences prefs, String rawPassword) {
        if (rawPassword == null || rawPassword.trim().isEmpty() || prefs == null) {
            return false;
        }

        char[] passwordChars = rawPassword.toCharArray();
        try {
            byte[] salt = generateSalt();
            byte[] hash = pbkdf2(passwordChars, salt);
            String storedValue = toHex(salt) + ":" + toHex(hash);

            prefs.edit()
                 .putString(KEY_PASSWORD_HASH, storedValue)
                 .apply();

            return true;
        } catch (Exception e) {
            return false;
        } finally {
            Arrays.fill(passwordChars, '\0');
        }
    }

    /**
     * Verifies candidate password against the stored PBKDF2 hash using constant-time comparison.
     *
     * @param prefs SharedPreferences instance
     * @param rawPassword Candidate password entered by the user
     * @return true if password matches, false otherwise
     */
    public static boolean verifyPassword(SharedPreferences prefs, String rawPassword) {
        if (rawPassword == null || rawPassword.trim().isEmpty() || prefs == null) {
            return false;
        }

        String stored = prefs.getString(KEY_PASSWORD_HASH, null);
        if (stored == null || !stored.contains(":")) {
            return false;
        }

        char[] passwordChars = rawPassword.toCharArray();
        try {
            String[] parts = stored.split(":", 2);
            if (parts.length != 2) return false;

            byte[] salt = fromHex(parts[0]);
            byte[] storedHash = fromHex(parts[1]);
            byte[] candidateHash = pbkdf2(passwordChars, salt);

            return MessageDigest.isEqual(storedHash, candidateHash);
        } catch (Exception e) {
            return false;
        } finally {
            Arrays.fill(passwordChars, '\0');
        }
    }

    /**
     * Checks if the app is currently unlocked in memory.
     */
    public static boolean isUnlocked() {
        return isAppUnlocked;
    }

    /**
     * Sets the in-memory unlock state.
     */
    public static void setUnlocked(boolean unlocked) {
        isAppUnlocked = unlocked;
    }

    /**
     * Clears stored password (for testing or reset).
     */
    public static void clearPassword(SharedPreferences prefs) {
        if (prefs != null) {
            prefs.edit().remove(KEY_PASSWORD_HASH).apply();
        }
        isAppUnlocked = false;
    }

    /**
     * Resets in-memory unlock state to locked (simulating app close/process restart).
     */
    public static void resetSession() {
        isAppUnlocked = false;
    }

    // --- Private Cryptographic Utilities ---

    private static byte[] generateSalt() {
        byte[] salt = new byte[SALT_BYTES];
        new SecureRandom().nextBytes(salt);
        return salt;
    }

    private static byte[] pbkdf2(char[] password, byte[] salt)
            throws NoSuchAlgorithmException, InvalidKeySpecException {
        PBEKeySpec spec = new PBEKeySpec(password, salt, PBKDF2_ITERATIONS, HASH_BITS);
        try {
            SecretKeyFactory skf = SecretKeyFactory.getInstance(PBKDF2_ALGORITHM);
            return skf.generateSecret(spec).getEncoded();
        } finally {
            spec.clearPassword();
        }
    }

    private static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b & 0xFF));
        }
        return sb.toString();
    }

    private static byte[] fromHex(String hex) {
        int len = hex.length();
        byte[] data = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            data[i / 2] = (byte) ((Character.digit(hex.charAt(i), 16) << 4)
                                 + Character.digit(hex.charAt(i + 1), 16));
        }
        return data;
    }
}
