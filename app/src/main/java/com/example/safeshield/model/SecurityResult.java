package com.example.safeshield.model;

import java.io.Serializable;
import java.util.ArrayList;
import java.util.List;

/**
 * A standard, reusable container representing security analysis results.
 */
public class SecurityResult implements Serializable {
    private final RiskLevel riskLevel;
    private final int riskScore; // 0 to 100
    private final String reason;
    private final long timestamp;
    private final String sourceModule;
    private final List<String> indicators;
    private final String explanation;
    private final String recommendation;

    private final ConfidenceLevel confidenceLevel;

    public SecurityResult(RiskLevel riskLevel, int riskScore, String reason, long timestamp, String sourceModule) {
        this(riskLevel, riskScore, reason, timestamp, sourceModule, new ArrayList<>(), reason, "No immediate action required.", ConfidenceLevel.LOW);
    }

    public SecurityResult(RiskLevel riskLevel, int riskScore, String reason, long timestamp, String sourceModule,
                          List<String> indicators, String explanation, String recommendation) {
        this(riskLevel, riskScore, reason, timestamp, sourceModule, indicators, explanation, recommendation,
             riskScore >= 75 ? ConfidenceLevel.HIGH : (riskScore >= 45 ? ConfidenceLevel.MEDIUM : ConfidenceLevel.LOW));
    }

    public SecurityResult(RiskLevel riskLevel, int riskScore, String reason, long timestamp, String sourceModule,
                          List<String> indicators, String explanation, String recommendation, ConfidenceLevel confidenceLevel) {
        this.riskLevel = riskLevel;
        // Bound risk score between 0 and 100
        this.riskScore = Math.max(0, Math.min(100, riskScore));
        this.reason = reason != null ? reason : "Unknown analysis result";
        this.timestamp = timestamp;
        this.sourceModule = sourceModule != null ? sourceModule : "Unknown Module";
        this.indicators = indicators != null ? indicators : new ArrayList<>();
        this.explanation = explanation != null ? explanation : this.reason;
        this.recommendation = recommendation != null ? recommendation : "No action required.";
        this.confidenceLevel = confidenceLevel != null ? confidenceLevel : ConfidenceLevel.LOW;
    }

    public ConfidenceLevel getConfidenceLevel() {
        return confidenceLevel;
    }

    public RiskLevel getRiskLevel() {
        return riskLevel;
    }

    public int getRiskScore() {
        return riskScore;
    }

    public String getReason() {
        return reason;
    }

    public long getTimestamp() {
        return timestamp;
    }

    public String getSourceModule() {
        return sourceModule;
    }

    public List<String> getIndicators() {
        return indicators;
    }

    public String getExplanation() {
        return explanation;
    }

    public String getRecommendation() {
        return recommendation;
    }

    @Override
    public String toString() {
        return "Source: " + sourceModule + "\n" +
               "Risk: " + riskLevel + "\n" +
               "Score: " + riskScore + "/100\n" +
               "Reason: " + reason;
    }
}
