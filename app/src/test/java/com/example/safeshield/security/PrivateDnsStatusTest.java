package com.example.safeshield.security;

import org.junit.Test;
import static org.junit.Assert.*;

/**
 * Tests for Private DNS status label logic.
 * These tests verify the pure string-to-label mapping without any Android runtime.
 */
public class PrivateDnsStatusTest {

    /**
     * Pure helper that mirrors the logic in SettingsFragment.refreshDnsStatus()
     * and HomeFragment.updatePrivateDnsStatusRow() so we can test it without Android.
     */
    private static String dnsLabel(String dnsMode) {
        if ("hostname".equals(dnsMode)) return "CONFIGURED";
        if ("opportunistic".equals(dnsMode)) return "SYSTEM CONTROLLED";
        if ("off".equals(dnsMode)) return "DNS: OFF";
        return "UNKNOWN";
    }

    @Test
    public void testDnsLabel_hostname_showsConfigured() {
        assertEquals("CONFIGURED", dnsLabel("hostname"));
    }

    @Test
    public void testDnsLabel_opportunistic_showsSystemControlled() {
        assertEquals("SYSTEM CONTROLLED", dnsLabel("opportunistic"));
    }

    @Test
    public void testDnsLabel_off_showsOff() {
        assertEquals("DNS: OFF", dnsLabel("off"));
    }

    @Test
    public void testDnsLabel_null_showsUnknown() {
        assertEquals("UNKNOWN", dnsLabel(null));
    }

    @Test
    public void testDnsLabel_unknown_showsUnknown() {
        assertEquals("UNKNOWN", dnsLabel("some_future_mode"));
    }

    @Test
    public void testDnsLabel_doesNotFakeActive_whenOff() {
        String label = dnsLabel("off");
        assertFalse("Must not claim ACTIVE or CONFIGURED when DNS is off",
            label.contains("ACTIVE") || label.contains("CONFIGURED"));
    }

    @Test
    public void testDnsLabel_doesNotFakeActive_whenNull() {
        String label = dnsLabel(null);
        assertFalse("Must not claim ACTIVE or CONFIGURED when DNS state is unknown",
            label.contains("ACTIVE") || label.contains("CONFIGURED"));
    }
}
