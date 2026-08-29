package com.example.safeshield.security;

import org.junit.Before;
import org.junit.Test;

import java.security.NoSuchAlgorithmException;
import java.security.spec.InvalidKeySpecException;
import java.util.HashSet;
import java.util.Set;

import static org.junit.Assert.*;

/**
 * Unit tests for PinManager.
 *
 * Uses MockSharedPreferences (an in-memory Map) so these run as pure JVM tests
 * with no Android runtime dependency.
 */
public class PinManagerTest {

    private MockSharedPreferences pinPrefs;

    @Before
    public void setUp() {
        pinPrefs = new MockSharedPreferences();
    }

    // ── PIN Setup ───────────────────────────────────────────────────────────────

    @Test
    public void testSetPin_succeedsForValidPin() {
        assertTrue(PinManager.setPin(pinPrefs, "1234"));
        assertTrue(PinManager.hasPin(pinPrefs));
        assertTrue(PinManager.isLockEnabled(pinPrefs));
    }

    @Test
    public void testSetPin_failsForTooShort() {
        assertFalse(PinManager.setPin(pinPrefs, "123"));
        assertFalse(PinManager.hasPin(pinPrefs));
    }

    @Test
    public void testSetPin_failsForTooLong() {
        assertFalse(PinManager.setPin(pinPrefs, "123456789")); // 9 digits
        assertFalse(PinManager.hasPin(pinPrefs));
    }

    @Test
    public void testSetPin_failsForNull() {
        assertFalse(PinManager.setPin(pinPrefs, null));
    }

    @Test
    public void testSetPin_succeedsFor8DigitBoundary() {
        assertTrue(PinManager.setPin(pinPrefs, "12345678"));
    }

    // ── PIN Verification ────────────────────────────────────────────────────────

    @Test
    public void testVerifyPin_correctPin_returnsSuccess() {
        PinManager.setPin(pinPrefs, "5678");
        PinManager.VerifyResult result = PinManager.verifyPin(pinPrefs, "5678");
        assertEquals(PinManager.VerifyResult.Status.SUCCESS, result.status);
    }

    @Test
    public void testVerifyPin_wrongPin_returnsFailure() {
        PinManager.setPin(pinPrefs, "5678");
        PinManager.VerifyResult result = PinManager.verifyPin(pinPrefs, "0000");
        assertEquals(PinManager.VerifyResult.Status.FAILURE, result.status);
    }

    @Test
    public void testVerifyPin_noPin_returnsNoPin() {
        PinManager.VerifyResult result = PinManager.verifyPin(pinPrefs, "1234");
        assertEquals(PinManager.VerifyResult.Status.NO_PIN, result.status);
    }

    @Test
    public void testVerifyPin_correctPinResetsFailCount() {
        PinManager.setPin(pinPrefs, "9999");
        PinManager.verifyPin(pinPrefs, "wrong");
        PinManager.verifyPin(pinPrefs, "wrong");
        assertEquals(2, PinManager.getFailCount(pinPrefs));

        PinManager.verifyPin(pinPrefs, "9999"); // correct
        assertEquals(0, PinManager.getFailCount(pinPrefs));
    }

    // ── Lockout after repeated failures ────────────────────────────────────────

    @Test
    public void testVerifyPin_locksOutAfter5Attempts() {
        PinManager.setPin(pinPrefs, "1111");
        for (int i = 0; i < 5; i++) {
            PinManager.verifyPin(pinPrefs, "wrong");
        }
        PinManager.VerifyResult result = PinManager.verifyPin(pinPrefs, "1111"); // even correct PIN
        assertEquals(PinManager.VerifyResult.Status.LOCKED_OUT, result.status);
        assertTrue(result.lockoutRemainingMs > 0);
    }

    @Test
    public void testVerifyPin_attemptsRemainingDecrements() {
        PinManager.setPin(pinPrefs, "2222");
        PinManager.VerifyResult r1 = PinManager.verifyPin(pinPrefs, "wrong");
        assertEquals(PinManager.VerifyResult.Status.FAILURE, r1.status);
        // After 1 wrong: 4 attempts remaining before lockout
        assertEquals(4, r1.attemptsRemaining);

        PinManager.VerifyResult r2 = PinManager.verifyPin(pinPrefs, "wrong");
        assertEquals(3, r2.attemptsRemaining);
    }

    // ── Clear PIN / Reset ───────────────────────────────────────────────────────

    @Test
    public void testClearPin_removesHashAndDisablesLock() {
        PinManager.setPin(pinPrefs, "3333");
        assertTrue(PinManager.isLockEnabled(pinPrefs));
        PinManager.clearPin(pinPrefs);
        assertFalse(PinManager.hasPin(pinPrefs));
        assertFalse(PinManager.isLockEnabled(pinPrefs));
    }

    @Test
    public void testClearPin_thenSetNewPin_works() {
        PinManager.setPin(pinPrefs, "4444");
        PinManager.clearPin(pinPrefs);
        PinManager.setPin(pinPrefs, "5555");

        PinManager.VerifyResult old = PinManager.verifyPin(pinPrefs, "4444");
        assertEquals(PinManager.VerifyResult.Status.FAILURE, old.status);

        PinManager.VerifyResult newResult = PinManager.verifyPin(pinPrefs, "5555");
        assertEquals(PinManager.VerifyResult.Status.SUCCESS, newResult.status);
    }

    // ── Hash security ──────────────────────────────────────────────────────────

    @Test
    public void testStoredHash_isNotPlaintext() {
        PinManager.setPin(pinPrefs, "6666");
        String stored = pinPrefs.getString(PinManager.KEY_PIN_HASH, null);
        assertNotNull(stored);
        // Must contain a colon (salt:hash format)
        assertTrue(stored.contains(":"));
        // Must not contain the raw PIN
        assertFalse(stored.contains("6666"));
    }

    @Test
    public void testSaltIsUnique_forSamePinSetTwice()
            throws NoSuchAlgorithmException, InvalidKeySpecException {
        PinManager.setPin(pinPrefs, "7777");
        String stored1 = pinPrefs.getString(PinManager.KEY_PIN_HASH, null);

        // Re-set with the same PIN — should produce a different salt
        pinPrefs = new MockSharedPreferences();
        PinManager.setPin(pinPrefs, "7777");
        String stored2 = pinPrefs.getString(PinManager.KEY_PIN_HASH, null);

        assertNotNull(stored1);
        assertNotNull(stored2);
        // Salts should almost certainly differ (random 16-byte salt)
        String salt1 = stored1.split(":")[0];
        String salt2 = stored2.split(":")[0];
        assertNotEquals("Salts must be random and unique", salt1, salt2);
    }

    @Test
    public void testDifferentPins_produceDifferentHashes() {
        PinManager.setPin(pinPrefs, "1234");
        String stored1 = pinPrefs.getString(PinManager.KEY_PIN_HASH, null);

        pinPrefs = new MockSharedPreferences();
        PinManager.setPin(pinPrefs, "5678");
        String stored2 = pinPrefs.getString(PinManager.KEY_PIN_HASH, null);

        assertNotEquals(stored1, stored2);
    }

    // ── Lockout state persistence ───────────────────────────────────────────────

    @Test
    public void testGetRemainingLockoutMs_zeroWhenNotLockedOut() {
        PinManager.setPin(pinPrefs, "8888");
        assertEquals(0L, PinManager.getRemainingLockoutMs(pinPrefs));
    }
}
