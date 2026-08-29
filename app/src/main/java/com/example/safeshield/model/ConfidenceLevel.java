package com.example.safeshield.model;

/**
 * Represents the confidence level of a threat detection result.
 */
public enum ConfidenceLevel {
    LOW,
    MEDIUM,
    HIGH;

    public String getDisplayName() {
        switch (this) {
            case LOW:
                return "LOW CONFIDENCE";
            case MEDIUM:
                return "MEDIUM CONFIDENCE";
            case HIGH:
                return "HIGH CONFIDENCE";
            default:
                return name();
        }
    }
}
