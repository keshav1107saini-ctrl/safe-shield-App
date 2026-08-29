package com.example.safeshield.detector;

import com.example.safeshield.model.RiskLevel;
import com.example.safeshield.model.SecurityResult;
import com.example.safeshield.utils.InputValidator;
import java.util.ArrayList;
import java.util.List;

/**
 * An aggregate rule-based detector that coordinates multiple threat detection sub-modules.
 */
public class RuleBasedDetector implements ThreatDetector {

    private final List<ThreatDetector> subDetectors;

    public RuleBasedDetector() {
        subDetectors = new ArrayList<>();
        subDetectors.add(new SpamDetector());
        subDetectors.add(new PhishingDetector());
        
        // Future extensions in Phase 2 can register other detectors here:
        // subDetectors.add(new ScreenContentDetector());
        // subDetectors.add(new WebContentDetector());
    }

    @Override
    public String getName() {
        return "RuleBasedDetector";
    }

    @Override
    public SecurityResult analyze(String content) {
        if (!InputValidator.isValidInput(content)) {
            return new SecurityResult(
                RiskLevel.SAFE, 
                0, 
                "Empty or invalid input provided for general security analysis.", 
                System.currentTimeMillis(), 
                getName()
            );
        }

        RiskLevel maxRisk = RiskLevel.SAFE;
        int maxScore = 0;
        StringBuilder reasonBuilder = new StringBuilder();
        int alertCount = 0;

        for (ThreatDetector detector : subDetectors) {
            SecurityResult result = detector.analyze(content);
            
            if (result.getRiskLevel() != RiskLevel.SAFE) {
                alertCount++;
                if (result.getRiskScore() > maxScore) {
                    maxScore = result.getRiskScore();
                    maxRisk = result.getRiskLevel();
                }
                
                if (reasonBuilder.length() > 0) {
                    reasonBuilder.append(" | ");
                }
                reasonBuilder.append("[").append(detector.getName()).append("] ").append(result.getReason());
            }
        }

        String finalReason = alertCount > 0 
            ? "Threat(s) detected: " + reasonBuilder.toString()
            : "Clean scan: No threats identified by active engines.";

        return new SecurityResult(
            maxRisk,
            maxScore,
            finalReason,
            System.currentTimeMillis(),
            getName()
        );
    }
}
