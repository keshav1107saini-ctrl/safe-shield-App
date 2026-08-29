package com.example.safeshield.detector;

import com.example.safeshield.model.RiskLevel;
import com.example.safeshield.model.SecurityResult;
import com.example.safeshield.utils.InputValidator;

/**
 * A rule-based demonstration Spam Detector.
 * Analyzes content offline for spam keywords without uploading user content to any server.
 */
public class SpamDetector implements ThreatDetector {

    private static final String[] SPAM_KEYWORDS = {
        "free gift", "claim now", "won a prize", "inheritance", 
        "million dollars", "act now", "limited time offer", 
        "click here to collect", "wire transfer", "unsecured loan"
    };

    @Override
    public String getName() {
        return "SpamDetector";
    }

    @Override
    public SecurityResult analyze(String content) {
        if (!InputValidator.isValidInput(content)) {
            return new SecurityResult(
                RiskLevel.SAFE, 
                0, 
                "Empty or invalid content provided for spam analysis.", 
                System.currentTimeMillis(), 
                getName()
            );
        }

        String lowerContent = content.toLowerCase();
        int matchCount = 0;
        StringBuilder matchedTerms = new StringBuilder();

        for (String keyword : SPAM_KEYWORDS) {
            if (lowerContent.contains(keyword)) {
                matchCount++;
                if (matchedTerms.length() > 0) {
                    matchedTerms.append(", ");
                }
                matchedTerms.append("'").append(keyword).append("'");
            }
        }

        RiskLevel riskLevel = RiskLevel.SAFE;
        int riskScore = 0;
        String reason = "No common spam indicators found.";

        if (matchCount == 1) {
            riskLevel = RiskLevel.SUSPICIOUS;
            riskScore = 45;
            reason = "Found suspicious spam-like phrase: " + matchedTerms.toString();
        } else if (matchCount > 1) {
            riskLevel = RiskLevel.DANGEROUS;
            riskScore = 80;
            reason = "Found multiple spam indicators: " + matchedTerms.toString();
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
