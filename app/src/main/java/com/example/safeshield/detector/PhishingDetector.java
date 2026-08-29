package com.example.safeshield.detector;

import com.example.safeshield.model.RiskLevel;
import com.example.safeshield.model.SecurityResult;
import com.example.safeshield.utils.InputValidator;
import java.util.regex.Pattern;
import java.util.regex.Matcher;

/**
 * A rule-based demonstration Phishing Detector.
 * Runs completely offline and avoids persistent logging of raw input strings.
 */
public class PhishingDetector implements ThreatDetector {

    private static final String[] PHISHING_PHRASES = {
        "verify your account", "suspend your card", "update password immediately",
        "unauthorized login detected", "secure billing details", "confirm your identity"
    };

    // Regex to match raw IP addresses in URLs
    private static final Pattern IP_URL_PATTERN = Pattern.compile(
        "https?://\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}(?::\\d+)?(?:/\\S*)?", 
        Pattern.CASE_INSENSITIVE
    );

    // Regex to match domains with multiple hyphens (e.g. secure-login-update.com)
    private static final Pattern DASH_URL_PATTERN = Pattern.compile(
        "https?://[\\w\\-]*\\-[\\w\\-]*\\-[\\w\\-]+\\.[a-z]{2,}(?:/\\S*)?", 
        Pattern.CASE_INSENSITIVE
    );

    @Override
    public String getName() {
        return "PhishingDetector";
    }

    @Override
    public SecurityResult analyze(String content) {
        if (!InputValidator.isValidInput(content)) {
            return new SecurityResult(
                RiskLevel.SAFE, 
                0, 
                "Empty or invalid content provided for phishing analysis.", 
                System.currentTimeMillis(), 
                getName()
            );
        }

        String lowerContent = content.toLowerCase();
        boolean hasPhishingPhrase = false;
        String foundPhrase = null;

        for (String phrase : PHISHING_PHRASES) {
            if (lowerContent.contains(phrase)) {
                hasPhishingPhrase = true;
                foundPhrase = phrase;
                break;
            }
        }

        boolean hasSuspiciousUrl = IP_URL_PATTERN.matcher(content).find() || DASH_URL_PATTERN.matcher(content).find();

        RiskLevel riskLevel = RiskLevel.SAFE;
        int riskScore = 0;
        String reason = "No common phishing indicators found.";

        if (hasPhishingPhrase && hasSuspiciousUrl) {
            riskLevel = RiskLevel.DANGEROUS;
            riskScore = 95;
            reason = "Critical phishing indicators: Suspicious link and urgent prompt (" + foundPhrase + ") detected.";
        } else if (hasSuspiciousUrl) {
            riskLevel = RiskLevel.DANGEROUS;
            riskScore = 85;
            reason = "Suspicious URL layout (IP address or hyphens) detected.";
        } else if (hasPhishingPhrase) {
            riskLevel = RiskLevel.SUSPICIOUS;
            riskScore = 55;
            reason = "Urgent call-to-action phrase detected: '" + foundPhrase + "'";
        }

        // Privacy rule: Scanned string content is NOT saved in the result model, 
        // only structural metadata/reasons are preserved.
        return new SecurityResult(
            riskLevel,
            riskScore,
            reason,
            System.currentTimeMillis(),
            getName()
        );
    }
}
