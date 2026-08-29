package com.example.safeshield.security;

import android.util.Log;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.spec.InvalidKeySpecException;
import java.util.Arrays;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/**
 * Manages Protection Lock PIN operations for SafeShield.
 *
 * Security guarantees:
 * - PIN hashed with PBKDF2+HMAC-SHA256, 100,000 iterations, 16-byte random salt.
 * - Stored as "hex(salt):hex(hash)" in SharedPreferences — NEVER plaintext.
 * - Comparison uses MessageDigest.isEqual() for constant-time evaluation.
 * - PIN value is NEVER logged.
 * - Brute-force protected: lockout after MAX_ATTEMPTS wrong guesses.
 * - Lockout persists across app restarts (stored in prefs as timestamp).
 */
public class PinManager {

    private static final String TAG = "SafeShield.PinManager";

    /** Safe logging wrapper — silently no-ops if android.util.Log is not available (JVM unit tests). */
    private static void logD(String msg) {
        try { Log.d(TAG, msg); } catch (Throwable ignored) {}
    }
    private static void logE(String msg) {
        try { Log.e(TAG, msg); } catch (Throwable ignored) {}
    }

    // Prefs keys — all stored in "safeshield_pin_store"
    public static final String PREFS_NAME        = "safeshield_pin_store";
    public static final String KEY_PIN_HASH      = "pin_hash";       // "hex(salt):hex(hash)"
    public static final String KEY_LOCK_ENABLED  = "lock_enabled";
    public static final String KEY_FAIL_COUNT    = "fail_count";
    public static final String KEY_LOCKOUT_UNTIL = "lockout_until"; // epoch ms


    // PBKDF2 parameters
    private static final int    PBKDF2_ITERATIONS = 100_000;
    private static final int    HASH_BITS         = 256;
    private static final int    SALT_BYTES        = 16;
    private static final String PBKDF2_ALGORITHM  = "PBKDF2WithHmacSHA256";

    // Lockout policy: exponential back-off (seconds) by attempt tier
    private static final int    MAX_ATTEMPTS      = 5;
    private static final long[] LOCKOUT_DURATIONS_MS = {
        30_000L,        // after tier 1 (5 wrong)
        300_000L,       // after tier 2 (10 wrong)
        900_000L        // after tier 3+ (15+ wrong)
    };

    // --- Public API ---

    /**
     * Hash and store a new PIN. Replaces any existing PIN.
     *
     * @param rawPin The raw PIN string entered by the user. Never stored or logged.
     * @param prefs  SharedPreferences instance from PREFS_NAME.
     * @return true if stored successfully.
     */
    public static boolean setPin(android.content.SharedPreferences prefs, String rawPin) {
        if (rawPin == null || rawPin.length() < 4 || rawPin.length() > 8) {
            return false;
        }
        try {
            byte[] salt = generateSalt();
            byte[] hash = pbkdf2(rawPin.toCharArray(), salt);
            String stored = toHex(salt) + ":" + toHex(hash);
            prefs.edit()
                 .putString(KEY_PIN_HASH, stored)
                 .putBoolean(KEY_LOCK_ENABLED, true)
                 .putInt(KEY_FAIL_COUNT, 0)
                 .putLong(KEY_LOCKOUT_UNTIL, 0L)
                 .apply();
            logD("PIN set successfully");
            return true;
        } catch (Exception e) {
            logE("PIN set failed: " + e.getMessage());
            return false;
        }
        // rawPin goes out of scope — no reference retained
    }

    /**
     * Verify a user-entered PIN against the stored hash.
     *
     * @param prefs  SharedPreferences instance from PREFS_NAME.
     * @param rawPin The PIN the user just typed. Never stored or logged.
     * @return VerifyResult indicating success, failure, or lockout.
     */
    public static VerifyResult verifyPin(android.content.SharedPreferences prefs, String rawPin) {
        // 1. Check lockout first
        long lockoutUntil = prefs.getLong(KEY_LOCKOUT_UNTIL, 0L);
        long now = System.currentTimeMillis();
        if (now < lockoutUntil) {
            return VerifyResult.lockedOut(lockoutUntil - now);
        }

        String stored = prefs.getString(KEY_PIN_HASH, null);
        if (stored == null || !stored.contains(":")) {
            return VerifyResult.noPin();
        }

        try {
            String[] parts = stored.split(":", 2);
            byte[] salt      = fromHex(parts[0]);
            byte[] storedHash = fromHex(parts[1]);
            byte[] inputHash  = pbkdf2(rawPin != null ? rawPin.toCharArray() : new char[0], salt);

            boolean match = MessageDigest.isEqual(storedHash, inputHash);
            // rawPin / inputHash go out of scope — no reference retained

            if (match) {
                // Reset failure counter on success
                prefs.edit()
                     .putInt(KEY_FAIL_COUNT, 0)
                     .putLong(KEY_LOCKOUT_UNTIL, 0L)
                     .apply();
                return VerifyResult.success();
            } else {
                return recordFailure(prefs);
            }
        } catch (Exception e) {
            logE("PIN verify error: " + e.getMessage());
            return VerifyResult.failure(0, 0);
        }
    }

    /** Returns true if a PIN has been set. */
    public static boolean hasPin(android.content.SharedPreferences prefs) {
        return prefs.contains(KEY_PIN_HASH) && prefs.getString(KEY_PIN_HASH, null) != null;
    }

    /** Returns true if Protection Lock is actively enabled. */
    public static boolean isLockEnabled(android.content.SharedPreferences prefs) {
        return prefs.getBoolean(KEY_LOCK_ENABLED, false) && hasPin(prefs);
    }

    /**
     * Clear the PIN and disable the Protection Lock.
     * Called during Forgot PIN recovery after user confirms.
     * History is NOT touched.
     */
    public static void clearPin(android.content.SharedPreferences prefs) {
        prefs.edit()
             .remove(KEY_PIN_HASH)
             .putBoolean(KEY_LOCK_ENABLED, false)
             .putInt(KEY_FAIL_COUNT, 0)
             .putLong(KEY_LOCKOUT_UNTIL, 0L)
             .apply();
        logD("PIN cleared (lock disabled)");
    }

    /**
     * Returns remaining lockout milliseconds, or 0 if not locked out.
     */
    public static long getRemainingLockoutMs(android.content.SharedPreferences prefs) {
        long lockoutUntil = prefs.getLong(KEY_LOCKOUT_UNTIL, 0L);
        long remaining = lockoutUntil - System.currentTimeMillis();
        return Math.max(0L, remaining);
    }

    /** Returns the current failed attempt count. */
    public static int getFailCount(android.content.SharedPreferences prefs) {
        return prefs.getInt(KEY_FAIL_COUNT, 0);
    }

    // --- Private helpers ---

    private static VerifyResult recordFailure(android.content.SharedPreferences prefs) {
        int failCount = prefs.getInt(KEY_FAIL_COUNT, 0) + 1;
        long lockoutUntil = 0L;

        if (failCount >= MAX_ATTEMPTS) {
            // Determine lockout tier
            int tier = Math.min((failCount / MAX_ATTEMPTS) - 1, LOCKOUT_DURATIONS_MS.length - 1);
            lockoutUntil = System.currentTimeMillis() + LOCKOUT_DURATIONS_MS[tier];
        }

        prefs.edit()
             .putInt(KEY_FAIL_COUNT, failCount)
             .putLong(KEY_LOCKOUT_UNTIL, lockoutUntil)
             .apply();

        int attemptsLeft = Math.max(0, MAX_ATTEMPTS - (failCount % MAX_ATTEMPTS == 0 ? MAX_ATTEMPTS : failCount % MAX_ATTEMPTS));
        return VerifyResult.failure(attemptsLeft, lockoutUntil > 0 ? lockoutUntil - System.currentTimeMillis() : 0);
    }

    private static byte[] generateSalt() {
        byte[] salt = new byte[SALT_BYTES];
        new SecureRandom().nextBytes(salt);
        return salt;
    }

    static byte[] pbkdf2(char[] password, byte[] salt)
            throws NoSuchAlgorithmException, InvalidKeySpecException {
        PBEKeySpec spec = new PBEKeySpec(password, salt, PBKDF2_ITERATIONS, HASH_BITS);
        try {
            SecretKeyFactory skf = SecretKeyFactory.getInstance(PBKDF2_ALGORITHM);
            return skf.generateSecret(spec).getEncoded();
        } finally {
            spec.clearPassword(); // zero out password chars in the spec
        }
    }

    static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b & 0xFF));
        }
        return sb.toString();
    }

    static byte[] fromHex(String hex) {
        int len = hex.length();
        byte[] data = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            data[i / 2] = (byte) ((Character.digit(hex.charAt(i), 16) << 4)
                                 + Character.digit(hex.charAt(i + 1), 16));
        }
        return data;
    }

    // --- Result type ---

    public static class VerifyResult {
        public enum Status { SUCCESS, FAILURE, LOCKED_OUT, NO_PIN }

        public final Status status;
        /** Remaining attempts before next lockout (only meaningful when status == FAILURE) */
        public final int attemptsRemaining;
        /** Remaining lockout duration in ms (only meaningful when status == LOCKED_OUT) */
        public final long lockoutRemainingMs;

        private VerifyResult(Status status, int attemptsRemaining, long lockoutRemainingMs) {
            this.status = status;
            this.attemptsRemaining = attemptsRemaining;
            this.lockoutRemainingMs = lockoutRemainingMs;
        }

        static VerifyResult success()                               { return new VerifyResult(Status.SUCCESS, 0, 0); }
        static VerifyResult failure(int left, long lockMs)         { return new VerifyResult(Status.FAILURE, left, lockMs); }
        static VerifyResult lockedOut(long remainingMs)            { return new VerifyResult(Status.LOCKED_OUT, 0, remainingMs); }
        static VerifyResult noPin()                                { return new VerifyResult(Status.NO_PIN, 0, 0); }

        public boolean isSuccess()   { return status == Status.SUCCESS; }
        public boolean isLockedOut() { return status == Status.LOCKED_OUT; }
    }
}
