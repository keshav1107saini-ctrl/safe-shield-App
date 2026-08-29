package com.example.safeshield.security;

import com.example.safeshield.detector.RuleBasedDetector;
import com.example.safeshield.detector.ThreatDetector;
import com.example.safeshield.model.RiskLevel;
import com.example.safeshield.model.SecurityResult;
import com.example.safeshield.privacy.PrivacyManager;
import com.example.safeshield.utils.InputValidator;

import java.util.ArrayList;
import java.util.List;

/**
 * Manages the security engine's operational lifecycle, active/paused state,
 * threat log history, and risk score calculation.
 */
public class SecurityManager {

    private static SecurityManager instance;
    private boolean protectionActive = true;
    private final ThreatDetector mainDetector;
    private final List<SecurityResult> recentEvents;
    private final PrivacyManager privacyManager;

    private RiskLevel currentRiskLevel = RiskLevel.SAFE;
    private int currentRiskScore = 0;
    private String currentRiskReason = "No threats detected.";

    private SecurityManager() {
        this.mainDetector = new RuleBasedDetector();
        this.recentEvents = new ArrayList<>();
        this.privacyManager = PrivacyManager.getInstance();
    }

    public static synchronized SecurityManager getInstance() {
        if (instance == null) {
            instance = new SecurityManager();
        }
        return instance;
    }

    public boolean isProtectionActive() {
        return protectionActive;
    }

    public void setProtectionActive(boolean active) {
        this.protectionActive = active;
        if (!active) {
            // Scrub risk when paused
            this.currentRiskLevel = RiskLevel.SAFE;
            this.currentRiskScore = 0;
            this.currentRiskReason = "Protection is paused.";
        } else {
            this.currentRiskReason = "Protection resumed. Clear scan status.";
        }
    }

    public SecurityResult scanContent(String content) {
        if (!protectionActive) {
            return new SecurityResult(
                RiskLevel.SAFE,
                0,
                "Scan skipped. Protection is paused.",
                System.currentTimeMillis(),
                "SecurityManager"
            );
        }

        // Validate input securely
        if (!InputValidator.isValidInput(content)) {
            return new SecurityResult(
                RiskLevel.SAFE,
                0,
                "Scan aborted. Invalid or empty content.",
                System.currentTimeMillis(),
                "SecurityManager"
            );
        }

        // Perform analysis
        SecurityResult result = mainDetector.analyze(content);

        // Update overall security status
        this.currentRiskLevel = result.getRiskLevel();
        this.currentRiskScore = result.getRiskScore();
        this.currentRiskReason = result.getReason();

        // Safe-scrub the event: we log the threat metadata, NEVER the raw content itself
        SecurityResult loggedResult = privacyManager.filterSensitiveContent(result);

        if (loggedResult.getRiskLevel() != RiskLevel.SAFE) {
            synchronized (recentEvents) {
                // Keep recent events history size small
                if (recentEvents.size() >= 5) {
                    recentEvents.remove(0);
                }
                recentEvents.add(loggedResult);
            }
        }

        // Return the clean result
        return result;
    }

    public RiskLevel getCurrentRiskLevel() {
        return currentRiskLevel;
    }

    public int getCurrentRiskScore() {
        return currentRiskScore;
    }

    public String getCurrentRiskReason() {
        return currentRiskReason;
    }

    public List<SecurityResult> getRecentEvents() {
        synchronized (recentEvents) {
            return new ArrayList<>(recentEvents);
        }
    }

    public void clearHistory() {
        synchronized (recentEvents) {
            recentEvents.clear();
        }
        this.currentRiskLevel = RiskLevel.SAFE;
        this.currentRiskScore = 0;
        this.currentRiskReason = "No threats detected.";
    }
}
