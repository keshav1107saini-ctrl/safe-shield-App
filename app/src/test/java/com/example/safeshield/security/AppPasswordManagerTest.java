package com.example.safeshield.security;

import org.junit.Before;
import org.junit.Test;

import static org.junit.Assert.*;

/**
 * Unit tests for SafeShield AppPasswordManager.
 * Tests password creation, validation, verification, session lock lifecycle,
 * and security properties (no plaintext storage).
 */
public class AppPasswordManagerTest {

    private MockSharedPreferences authPrefs;

    @Before
    public void setUp() {
        authPrefs = new MockSharedPreferences();
        AppPasswordManager.resetSession();
    }

    // ── First Launch: Password Creation ─────────────────────────────────────────

    @Test
    public void testFirstLaunch_initiallyHasNoPassword() {
        assertFalse(AppPasswordManager.hasPassword(authPrefs));
        assertFalse(AppPasswordManager.isUnlocked());
    }

    @Test
    public void testSetPassword_succeedsForValidPassword() {
        boolean result = AppPasswordManager.setPassword(authPrefs, "MySecretP@ssword123");
        assertTrue(result);
        assertTrue(AppPasswordManager.hasPassword(authPrefs));
    }

    @Test
    public void testSetPassword_failsForEmptyPassword() {
        boolean result = AppPasswordManager.setPassword(authPrefs, "");
        assertFalse(result);
        assertFalse(AppPasswordManager.hasPassword(authPrefs));
    }

    @Test
    public void testSetPassword_failsForWhitespacePassword() {
        boolean result = AppPasswordManager.setPassword(authPrefs, "   ");
        assertFalse(result);
        assertFalse(AppPasswordManager.hasPassword(authPrefs));
    }

    @Test
    public void testSetPassword_failsForNullPassword() {
        boolean result = AppPasswordManager.setPassword(authPrefs, null);
        assertFalse(result);
        assertFalse(AppPasswordManager.hasPassword(authPrefs));
    }

    // ── Future Launches: Password Verification ──────────────────────────────────

    @Test
    public void testVerifyPassword_correctPassword_returnsTrue() {
        AppPasswordManager.setPassword(authPrefs, "SafeShieldPass2026!");
        boolean verified = AppPasswordManager.verifyPassword(authPrefs, "SafeShieldPass2026!");
        assertTrue(verified);
    }

    @Test
    public void testVerifyPassword_wrongPassword_returnsFalse() {
        AppPasswordManager.setPassword(authPrefs, "SafeShieldPass2026!");
        boolean verified = AppPasswordManager.verifyPassword(authPrefs, "WrongPassword123");
        assertFalse(verified);
    }

    @Test
    public void testVerifyPassword_emptyOrNull_returnsFalse() {
        AppPasswordManager.setPassword(authPrefs, "SafeShieldPass2026!");
        assertFalse(AppPasswordManager.verifyPassword(authPrefs, ""));
        assertFalse(AppPasswordManager.verifyPassword(authPrefs, "   "));
        assertFalse(AppPasswordManager.verifyPassword(authPrefs, null));
    }

    @Test
    public void testVerifyPassword_whenNoPasswordSet_returnsFalse() {
        assertFalse(AppPasswordManager.verifyPassword(authPrefs, "SomePassword"));
    }

    // ── Session Unlock & Process Death Simulation ───────────────────────────────

    @Test
    public void testUnlockSession_tracksStateInMemory() {
        assertFalse(AppPasswordManager.isUnlocked());
        AppPasswordManager.setUnlocked(true);
        assertTrue(AppPasswordManager.isUnlocked());
    }

    @Test
    public void testAppRestart_resetsSessionState() {
        AppPasswordManager.setPassword(authPrefs, "ValidPass123");
        AppPasswordManager.setUnlocked(true);
        assertTrue(AppPasswordManager.isUnlocked());

        // Simulate app closing / process death
        AppPasswordManager.resetSession();
        assertFalse(AppPasswordManager.isUnlocked());
        assertTrue(AppPasswordManager.hasPassword(authPrefs));

        // Unlocking with correct password succeeds
        assertTrue(AppPasswordManager.verifyPassword(authPrefs, "ValidPass123"));
        AppPasswordManager.setUnlocked(true);
        assertTrue(AppPasswordManager.isUnlocked());
    }

    // ── Security & Cryptographic Invariants ─────────────────────────────────────

    @Test
    public void testStoredHash_isNotPlaintext() {
        String rawPassword = "SuperConfidentialPassword99!";
        AppPasswordManager.setPassword(authPrefs, rawPassword);

        String stored = authPrefs.getString(AppPasswordManager.KEY_PASSWORD_HASH, null);
        assertNotNull(stored);
        assertTrue("Stored format must be salt:hash", stored.contains(":"));
        assertFalse("Raw plaintext password must NEVER be in storage", stored.contains(rawPassword));
    }

    @Test
    public void testSaltUniqueness_forSamePassword() {
        String rawPassword = "IdenticalPassword123";
        AppPasswordManager.setPassword(authPrefs, rawPassword);
        String stored1 = authPrefs.getString(AppPasswordManager.KEY_PASSWORD_HASH, null);

        MockSharedPreferences authPrefs2 = new MockSharedPreferences();
        AppPasswordManager.setPassword(authPrefs2, rawPassword);
        String stored2 = authPrefs2.getString(AppPasswordManager.KEY_PASSWORD_HASH, null);

        assertNotNull(stored1);
        assertNotNull(stored2);
        String salt1 = stored1.split(":")[0];
        String salt2 = stored2.split(":")[0];
        assertNotEquals("Random salt must be unique across password creations", salt1, salt2);
    }

    @Test
    public void testClearPassword_removesHashAndResetsState() {
        AppPasswordManager.setPassword(authPrefs, "PassToClear");
        AppPasswordManager.setUnlocked(true);
        assertTrue(AppPasswordManager.hasPassword(authPrefs));

        AppPasswordManager.clearPassword(authPrefs);
        assertFalse(AppPasswordManager.hasPassword(authPrefs));
        assertFalse(AppPasswordManager.isUnlocked());
    }
}
