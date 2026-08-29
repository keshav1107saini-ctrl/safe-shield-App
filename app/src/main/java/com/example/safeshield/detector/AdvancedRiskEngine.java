package com.example.safeshield.detector;

import com.example.safeshield.model.ConfidenceLevel;
import com.example.safeshield.model.RiskLevel;
import com.example.safeshield.model.SecurityResult;
import com.example.safeshield.intelligence.SafeShieldThreatIntel;

import java.io.File;
import java.io.FileInputStream;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Advanced Risk Engine coordinating multiple safety detectors.
 * Combines signals explainably, accounts for multiple detector agreement,
 * assigns confidence levels, and formats explanations in Threat Explanation 2.0 style.
 */
public class AdvancedRiskEngine {

    private static final Pattern URL_PATTERN = Pattern.compile(
            "https?://\\S+|www\\.\\S+", Pattern.CASE_INSENSITIVE);

    private final Object context;
    private final SpamDetector spamDetector;
    private final PhishingDetector phishingDetector;
    private final UrlDetector urlDetector;
    private final SafeShieldThreatIntel threatIntel;

    public AdvancedRiskEngine(Object context) {
        this.context = context;
        this.spamDetector = new SpamDetector();
        this.phishingDetector = new PhishingDetector();
        this.urlDetector = new UrlDetector();
        this.threatIntel = new SafeShieldThreatIntel(context);
    }

    /**
     * Aggregates multiple safety signals and returns an explainable SecurityResult.
     */
    public SecurityResult analyze(String content, String sourceContext) {
        if (content == null || content.trim().isEmpty()) {
            return new SecurityResult(
                    RiskLevel.SAFE,
                    0,
                    "Clean: No content provided",
                    System.currentTimeMillis(),
                    "AdvancedRiskEngine",
                    new ArrayList<>(),
                    "No content was provided for analysis.",
                    "No action required.",
                    ConfidenceLevel.LOW
            );
        }

        List<String> indicators = new ArrayList<>();
        List<String> evidenceTrace = new ArrayList<>();
        List<String> recommendations = new ArrayList<>();
        
        int baseMaxScore = 0;
        int agreementBonus = 0;
        boolean hasSpamFlag = false;
        boolean hasPhishFlag = false;
        boolean hasUrlFlag = false;
        boolean hasFileFlag = false;
        boolean hasIntelFlag = false;
        
        String matchedUrl = null;
        String threatCategory = "Suspicious Content Indicators";

        // 1. Check if content is a file path (for Download monitoring)
        if ("Download".equalsIgnoreCase(sourceContext) || content.contains(File.separator)) {
            File file = new File(content.trim());
            if (file.exists()) {
                FileThreatAnalyzer fileAnalyzer = new FileThreatAnalyzer(context);
                SecurityResult fileRes = fileAnalyzer.analyze(content);
                if (fileRes.getRiskLevel() != RiskLevel.SAFE && fileRes.getRiskLevel() != RiskLevel.LOW) {
                    hasFileFlag = true;
                    int fScore = fileRes.getRiskScore();
                    baseMaxScore = Math.max(baseMaxScore, fScore);
                    indicators.addAll(fileRes.getIndicators());
                    evidenceTrace.add("FileThreatAnalyzer flagged file characteristics: " + fileRes.getReason() + " (Score contribution: " + fScore + ")");
                    
                    // Check file hash reputation online/offline
                    String fileHash = calculateSHA256(file);
                    if (fileHash != null && threatIntel.isFileHashMalicious(fileHash)) {
                        hasIntelFlag = true;
                        threatCategory = "Known Malicious Package Signature";
                        evidenceTrace.add("ThreatIntelligence matched hash signature in local reputation cache (Extra Score: +40)");
                        agreementBonus += 40;
                    }
                    recommendations.add(fileRes.getRecommendation());
                }
            }
        }

        // 2. Perform URL extraction & reputation analysis
        Matcher urlMatcher = URL_PATTERN.matcher(content);
        if (urlMatcher.find()) {
            matchedUrl = urlMatcher.group();
            SecurityResult urlRes = urlDetector.analyze(matchedUrl);
            if (urlRes.getRiskLevel() != RiskLevel.SAFE && urlRes.getRiskLevel() != RiskLevel.LOW) {
                hasUrlFlag = true;
                int uScore = urlRes.getRiskScore();
                baseMaxScore = Math.max(baseMaxScore, uScore);
                indicators.addAll(urlRes.getIndicators());
                evidenceTrace.add("UrlDetector flagged URL structure: " + urlRes.getReason() + " (Score contribution: " + uScore + ")");
                recommendations.add("Do NOT open links from unverified message alerts.");
            }

            // Check URL via threat intelligence provider
            if (threatIntel.isUrlMalicious(matchedUrl)) {
                hasIntelFlag = true;
                threatCategory = "Known Malicious Domain (Phishing)";
                evidenceTrace.add("ThreatIntelligence matched URL domain in local reputation database (Extra Score: +45)");
                agreementBonus += 45;
                recommendations.add("Delete this notification alert immediately; do NOT open the phishing link.");
            }
        }

        // 3. Perform text heuristics scans
        SecurityResult spamRes = spamDetector.analyze(content);
        if (spamRes.getRiskLevel() != RiskLevel.SAFE && spamRes.getRiskLevel() != RiskLevel.LOW) {
            hasSpamFlag = true;
            int sScore = spamRes.getRiskScore();
            baseMaxScore = Math.max(baseMaxScore, sScore);
            indicators.add("Spam heuristics");
            evidenceTrace.add("SpamDetector matched spam layout: " + spamRes.getReason() + " (Score contribution: " + sScore + ")");
            recommendations.add("Treat high-pressure prize or offer claims as spam.");
        }

        SecurityResult phishRes = phishingDetector.analyze(content);
        if (phishRes.getRiskLevel() != RiskLevel.SAFE && phishRes.getRiskLevel() != RiskLevel.LOW) {
            hasPhishFlag = true;
            int pScore = phishRes.getRiskScore();
            baseMaxScore = Math.max(baseMaxScore, pScore);
            indicators.add("Phishing heuristics");
            evidenceTrace.add("PhishingDetector matched social engineering: " + phishRes.getReason() + " (Score contribution: " + pScore + ")");
            recommendations.add("Never supply account credentials or passwords over text.");
        }

        // 4. Compute Multiple Detector Agreement
        int agreementSignals = 0;
        if (hasSpamFlag) agreementSignals++;
        if (hasPhishFlag) agreementSignals++;
        if (hasUrlFlag) agreementSignals++;
        if (hasFileFlag) agreementSignals++;
        if (hasIntelFlag) agreementSignals++;

        if (agreementSignals >= 2) {
            // Logical agreement bonus instead of averaging
            int bonus = 10;
            if (hasPhishFlag && hasUrlFlag) {
                bonus = 15; // High phishing + URL probability
                threatCategory = "Phishing Delivery Attack Pattern";
            } else if (hasFileFlag && hasUrlFlag) {
                bonus = 12; // Sideload link download
                threatCategory = "Sideload Dropper Pattern";
            }
            agreementBonus += bonus;
            evidenceTrace.add("Multiple engine agreement (matched " + agreementSignals + " signals) adding +" + bonus + " confidence bonus.");
        }

        int finalScore = baseMaxScore + agreementBonus;
        finalScore = Math.max(0, Math.min(100, finalScore));

        // Determine Risk Level
        RiskLevel riskLevel = RiskLevel.SAFE;
        if (finalScore >= 75) riskLevel = RiskLevel.CRITICAL;
        else if (finalScore >= 50) riskLevel = RiskLevel.HIGH;
        else if (finalScore >= 25) riskLevel = RiskLevel.MEDIUM;
        else if (finalScore > 0) riskLevel = RiskLevel.LOW;

        // Determine Confidence Level
        ConfidenceLevel confidenceLevel = ConfidenceLevel.LOW;
        if (agreementSignals >= 3 || hasIntelFlag) {
            confidenceLevel = ConfidenceLevel.HIGH;
        } else if (agreementSignals == 2 || finalScore >= 50) {
            confidenceLevel = ConfidenceLevel.MEDIUM;
        }

        // Synthesis of THREAT EXPLANATION 2.0 layout:
        // formatted specifically for ScanResultFragment custom bullet and pipe parsing.
        StringBuilder explanation = new StringBuilder();
        explanation.append("• Threat Classification | Threat Type: ").append(threatCategory).append("\n");
        explanation.append("• Scan Location | Source Context: Detected in ").append(sourceContext != null ? sourceContext : "System Scan").append("\n");
        explanation.append("• Risk Severity | Assessment: ").append(riskLevel.getDisplayName()).append(" (Risk Score: ").append(finalScore).append("/100)\n");
        explanation.append("• Confidence Rating | Alignment: ").append(confidenceLevel.getDisplayName()).append(" (Based on detector signal alignment)\n");
        
        if (evidenceTrace.isEmpty()) {
            explanation.append("• Safe Content | Evidence: No safety rules were triggered. Content matches normal communication patterns.\n");
        } else {
            for (String trace : evidenceTrace) {
                explanation.append("• Risky Indicator | Evidence: ").append(trace).append("\n");
            }
        }
        
        if (recommendations.isEmpty()) {
            explanation.append("• Recommended Action | Security Tip: No immediate action required. Monitor standard updates.\n");
        } else {
            for (String rec : recommendations) {
                explanation.append("• Recommended Action | Security Tip: ").append(rec).append("\n");
            }
        }

        String summary = indicators.isEmpty() 
            ? "No security risks identified."
            : "Flagged threat: " + String.join(", ", indicators);

        return new SecurityResult(
                riskLevel,
                finalScore,
                summary,
                System.currentTimeMillis(),
                "AdvancedRiskEngine",
                indicators,
                explanation.toString().trim(),
                recommendations.isEmpty() ? "No action required." : recommendations.get(0),
                confidenceLevel
        );
    }

    private String calculateSHA256(File file) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            try (FileInputStream fis = new FileInputStream(file)) {
                byte[] buffer = new byte[8192];
                int read;
                while ((read = fis.read(buffer)) != -1) {
                    digest.update(buffer, 0, read);
                }
            }
            byte[] hashBytes = digest.digest();
            StringBuilder sb = new StringBuilder();
            for (byte b : hashBytes) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (Exception e) {
            return null;
        }
    }
}
