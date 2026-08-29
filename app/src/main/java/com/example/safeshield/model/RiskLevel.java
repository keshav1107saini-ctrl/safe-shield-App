package com.example.safeshield.model;

/**
 * Risk classification levels for the SafeShield security engine.
 */
public enum RiskLevel {
    SAFE,
    SUSPICIOUS,
    DANGEROUS,
    LOW,
    MEDIUM,
    HIGH,
    CRITICAL;

    /**
     * Maps any RiskLevel (including Phase 1 levels) to a Phase 2 displayable name.
     */
    public String getDisplayName() {
        switch (this) {
            case SAFE:
            case LOW:
                return "LOW RISK";
            case SUSPICIOUS:
            case MEDIUM:
                return "MEDIUM RISK";
            case DANGEROUS:
            case HIGH:
                return "HIGH RISK";
            case CRITICAL:
                return "CRITICAL RISK";
            default:
                return name();
        }
    }
}
