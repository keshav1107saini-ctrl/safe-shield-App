package com.example.safeshield.detector;

import com.example.safeshield.model.RiskLevel;
import com.example.safeshield.model.SecurityResult;
import com.example.safeshield.utils.InputValidator;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

public class MessageDetector implements ThreatDetector {

    // Regex patterns for message heuristics
    private static final Pattern URL_PATTERN = Pattern.compile(
            "https?://\\S+|www\\.\\S+", Pattern.CASE_INSENSITIVE);
    
    private static final Pattern IP_URL_PATTERN = Pattern.compile(
            "https?://\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}", Pattern.CASE_INSENSITIVE);
            
    private static final Pattern DASH_URL_PATTERN = Pattern.compile(
            "https?://[\\w\\-]*\\-[\\w\\-]*\\-[\\w\\-]+\\.[a-z]{2,}", Pattern.CASE_INSENSITIVE);

    private static final Pattern PHONE_PATTERN = Pattern.compile(
            "\\+?\\d{1,4}[-\\s]?\\(?\\d{1,3}?\\)?[-\\s]?\\d{3,4}[-\\s]?\\d{3,4}", Pattern.CASE_INSENSITIVE);

    // Keywords grouped by heuristic
    private static final String[] URGENCY_KEYWORDS = {
            "immediately", "urgent", "act now", "action required", "limited time", 
            "within 24 hours", "asap", "hurry", "expire today"
    };

    private static final String[] CREDENTIAL_KEYWORDS = {
            "verify your account", "confirm identity", "update password", "login details", 
            "reset pin", "enter credentials", "security question"
    };

    private static final String[] PAYMENT_KEYWORDS = {
            "wire transfer", "transfer cash", "send money", "payment required", 
            "bank details", "gift card", "crypto", "bitcoin", "direct deposit"
    };

    private static final String[] PRIZE_KEYWORDS = {
            "won a prize", "free gift", "million dollars", "lottery", "congratulations", 
            "winner", "gift card voucher", "cash prize"
    };

    private static final String[] SUSPENSION_KEYWORDS = {
            "suspended", "deactivated", "disabled", "closed permanently", "blocked your account", 
            "card frozen", "hold placed"
    };

    private static final String[] IMPERSONATION_KEYWORDS = {
            "security team", "customer support", "hi mom", "hi dad", "official alert", 
            "helpdesk", "administrator", "bank alert"
    };

    @Override
    public String getName() {
        return "MessageDetector";
    }

    @Override
    public SecurityResult analyze(String content) {
        if (!InputValidator.isValidInput(content)) {
            return new SecurityResult(
                    RiskLevel.LOW,
                    0,
                    "Empty or invalid message content.",
                    System.currentTimeMillis(),
                    getName(),
                    new ArrayList<>(),
                    "The message is empty or invalid.",
                    "No action required."
            );
        }

        String lowerContent = content.toLowerCase();
        List<String> indicators = new ArrayList<>();
        List<String> explanationsHeaders = new ArrayList<>();
        List<String> explanations = new ArrayList<>();
        List<String> recommendations = new ArrayList<>();
        
        int score = 0;

        // 1. Check for URL indicators
        java.util.regex.Matcher urlMatcher = URL_PATTERN.matcher(content);
        boolean hasUrl = urlMatcher.find();
        if (hasUrl) {
            String matchedUrl = urlMatcher.group();
            if (IP_URL_PATTERN.matcher(content).find()) {
                indicators.add("IP-address URL");
                explanationsHeaders.add("\"" + matchedUrl + "\" | Suspicious URL indicator");
                explanations.add("Phishing sites often use raw IP addresses instead of registered domain names to hide identity.");
                score += 40;
            } else if (DASH_URL_PATTERN.matcher(content).find()) {
                indicators.add("Suspicious domain format");
                explanationsHeaders.add("\"" + matchedUrl + "\" | Suspicious URL indicator");
                explanations.add("The link contains multiple consecutive hyphens, which is a common trick used to spoof legitimate brand URLs.");
                score += 35;
            } else if (content.contains("http://")) {
                indicators.add("Unencrypted Link (HTTP)");
                explanationsHeaders.add("\"" + matchedUrl + "\" | Suspicious URL indicator");
                explanations.add("The link uses unencrypted HTTP communication, exposing transmitted credentials or personal data to interception.");
                score += 25;
            } else {
                indicators.add("Unverified URL link");
                explanationsHeaders.add("\"" + matchedUrl + "\" | Suspicious URL indicator");
                explanations.add("The message contains a web link, a typical vehicle used to deliver malware or direct you to phishing forms.");
                score += 15;
            }
            recommendations.add("Do NOT tap or click on any link inside this message.");
        }

        // 2. Check for Urgency Language
        boolean hasUrgency = false;
        String matchedUrgency = "";
        for (String kw : URGENCY_KEYWORDS) {
            int index = lowerContent.indexOf(kw);
            if (index != -1) {
                hasUrgency = true;
                matchedUrgency = content.substring(index, index + kw.length());
                break;
            }
        }
        if (hasUrgency) {
            indicators.add("Urgency Manipulation");
            explanationsHeaders.add("\"" + matchedUrgency + "\" | Urgency/threat language");
            explanations.add("Scammers demand immediate action (e.g., 'act now') to provoke fear and prevent you from verifying the request.");
            score += 20;
            recommendations.add("Take your time; legitimate businesses will not pressure you to act immediately.");
        }

        // 3. Check for Credential Requests
        boolean hasCreds = false;
        String matchedCreds = "";
        for (String kw : CREDENTIAL_KEYWORDS) {
            int index = lowerContent.indexOf(kw);
            if (index != -1) {
                hasCreds = true;
                matchedCreds = content.substring(index, index + kw.length());
                break;
            }
        }
        if (hasCreds) {
            indicators.add("Credential request");
            explanationsHeaders.add("\"" + matchedCreds + "\" | Social-engineering indicator");
            explanations.add("The text requests sensitive information such as account passwords, login credentials, or verification PINs.");
            score += 35;
            recommendations.add("Never share your passwords, PINs, or sensitive profile details via SMS or chat.");
        }

        // 4. Check for Payment Requests
        boolean hasPayment = false;
        String matchedPayment = "";
        for (String kw : PAYMENT_KEYWORDS) {
            int index = lowerContent.indexOf(kw);
            if (index != -1) {
                hasPayment = true;
                matchedPayment = content.substring(index, index + kw.length());
                break;
            }
        }
        if (hasPayment) {
            indicators.add("Financial/Payment request");
            explanationsHeaders.add("\"" + matchedPayment + "\" | Financial Request");
            explanations.add("The message asks for a wire transfer, gift cards, crypto deposits, or direct cash transfers.");
            score += 30;
            recommendations.add("Refuse any unsolicited requests for cash transfers, gift cards, or crypto investments.");
        }

        // 5. Check for Prize/Lottery Scams
        boolean hasPrize = false;
        String matchedPrize = "";
        for (String kw : PRIZE_KEYWORDS) {
            int index = lowerContent.indexOf(kw);
            if (index != -1) {
                hasPrize = true;
                matchedPrize = content.substring(index, index + kw.length());
                break;
            }
        }
        if (hasPrize) {
            indicators.add("Prize/Lottery bait");
            explanationsHeaders.add("\"" + matchedPrize + "\" | Prize/Lottery bait");
            explanations.add("Offers of free gifts, cash winnings, or rewards are designed to lure you into paying processing fees or entering credentials.");
            score += 25;
            recommendations.add("Ignore lottery or reward claims if you did not actively enter a official contest.");
        }

        // 6. Check for Account Suspension Threats
        boolean hasSuspension = false;
        String matchedSuspension = "";
        for (String kw : SUSPENSION_KEYWORDS) {
            int index = lowerContent.indexOf(kw);
            if (index != -1) {
                hasSuspension = true;
                matchedSuspension = content.substring(index, index + kw.length());
                break;
            }
        }
        if (hasSuspension) {
            indicators.add("Account suspension threat");
            explanationsHeaders.add("\"" + matchedSuspension + "\" | Account suspension threat");
            explanations.add("Threats that your card, account, or profile is suspended/frozen are designed to cause panic.");
            score += 30;
            recommendations.add("Verify your account status by logging into the official app or website directly, not through links here.");
        }

        // 7. Check for Impersonation Patterns
        boolean hasImpersonation = false;
        String matchedImpersonation = "";
        for (String kw : IMPERSONATION_KEYWORDS) {
            int index = lowerContent.indexOf(kw);
            if (index != -1) {
                hasImpersonation = true;
                matchedImpersonation = content.substring(index, index + kw.length());
                break;
            }
        }
        if (hasImpersonation) {
            indicators.add("Identity Impersonation");
            explanationsHeaders.add("\"" + matchedImpersonation + "\" | Identity Impersonation");
            explanations.add("The text claims to come from administrative staff, support, or a family member to establish trust.");
            score += 20;
            recommendations.add("Contact the sender through a pre-saved official contact detail to confirm their identity.");
        }

        // 8. Check for Suspicious Phone Numbers/Short codes
        java.util.regex.Matcher phoneMatcher = PHONE_PATTERN.matcher(content);
        boolean hasSuspiciousPhone = phoneMatcher.find();
        if (hasSuspiciousPhone && lowerContent.contains("call")) {
            String matchedPhone = phoneMatcher.group();
            indicators.add("Suspicious callback number");
            explanationsHeaders.add("\"" + matchedPhone + "\" | Suspicious callback number");
            explanations.add("Scammers include fake support numbers to route you directly to fraudulent call centers.");
            score += 20;
            recommendations.add("Do NOT call phone numbers supplied directly in suspicious messages.");
        }

        // Determine Risk Level based on aggregated score
        RiskLevel riskLevel = RiskLevel.LOW;
        if (score >= 75) {
            riskLevel = RiskLevel.CRITICAL;
        } else if (score >= 50) {
            riskLevel = RiskLevel.HIGH;
        } else if (score >= 25) {
            riskLevel = RiskLevel.MEDIUM;
        }

        // Construct dynamic reason summary
        String reasonSummary;
        if (indicators.isEmpty()) {
            reasonSummary = "No suspicious indicators identified. The message appears safe.";
        } else {
            reasonSummary = "Message flagged: " + String.join(", ", indicators) + " detected.";
        }

        // Explanations synthesis
        StringBuilder whyDangerous = new StringBuilder();
        if (indicators.isEmpty()) {
            whyDangerous.append("The system analyzed the message structure, hyperlinks, and keyword choices, finding no patterns typically associated with spam, phishing, or financial fraud.");
        } else {
            whyDangerous.append("The message triggered several safety rules:\n");
            for (int i = 0; i < indicators.size(); i++) {
                whyDangerous.append("• ").append(explanationsHeaders.get(i)).append(": ").append(explanations.get(i)).append("\n");
            }
        }

        // Recommendations synthesis
        StringBuilder recommendedAction = new StringBuilder();
        if (recommendations.isEmpty()) {
            recommendedAction.append("No immediate action required. You can safely treat this message as normal communications.");
        } else {
            recommendedAction.append("Recommended steps:\n");
            for (int i = 0; i < recommendations.size(); i++) {
                recommendedAction.append("- ").append(recommendations.get(i)).append("\n");
            }
        }

        return new SecurityResult(
                riskLevel,
                score,
                reasonSummary,
                System.currentTimeMillis(),
                getName(),
                indicators,
                whyDangerous.toString().trim(),
                recommendedAction.toString().trim()
        );
    }
}
