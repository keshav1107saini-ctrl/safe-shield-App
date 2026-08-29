package com.example.safeshield.detector;

import com.example.safeshield.model.RiskLevel;
import com.example.safeshield.model.SecurityResult;
import com.example.safeshield.utils.InputValidator;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

public class UrlDetector implements ThreatDetector {

    // Common URL shortening domains
    private static final String[] SHORTENER_DOMAINS = {
            "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "buff.ly", "adf.ly", 
            "bit.do", "ow.ly", "rebrand.ly", "tiny.cc", "lnk.to"
    };

    // Words commonly found in phishing pages
    private static final String[] PHISHING_PATHS = {
            "login", "signin", "verify", "update-password", "secure-billing", "confirm-identity",
            "account-update", "reset-login", "webapps/mpp", "auth", "credential", "my-account"
    };

    // Regex patterns
    private static final Pattern IP_HOST_PATTERN = Pattern.compile(
            "^https?://\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}(?::\\d+)?(?:/|$)", Pattern.CASE_INSENSITIVE);
            
    private static final Pattern MULTIPLE_DASHES_PATTERN = Pattern.compile(
            "https?://[\\w\\-]*\\-[\\w\\-]*\\-[\\w\\-]+\\.[a-z]{2,}", Pattern.CASE_INSENSITIVE);

    @Override
    public String getName() {
        return "UrlDetector";
    }

    @Override
    public SecurityResult analyze(String content) {
        if (!InputValidator.isValidInput(content)) {
            return new SecurityResult(
                    RiskLevel.LOW,
                    0,
                    "Empty or invalid URL content.",
                    System.currentTimeMillis(),
                    getName(),
                    new ArrayList<>(),
                    "The URL provided is empty or invalid.",
                    "No action required."
            );
        }

        String url = content.trim();
        String lowerUrl = url.toLowerCase();
        
        List<String> indicators = new ArrayList<>();
        List<String> explanations = new ArrayList<>();
        List<String> recommendations = new ArrayList<>();
        
        int score = 0;

        // 1. Check if URL starts with standard protocols
        if (!lowerUrl.startsWith("http://") && !lowerUrl.startsWith("https://")) {
            // Prepend https:// for parsing purposes if it is just a plain domain
            url = "https://" + url;
            lowerUrl = url.toLowerCase();
        }

        // 2. HTTPS availability check
        if (lowerUrl.startsWith("http://")) {
            indicators.add("Unencrypted Protocol (HTTP)");
            explanations.add("The link uses plain http instead of secure https. Traffic is unencrypted, meaning credentials can be sniffed.");
            score += 25;
            recommendations.add("Avoid entering passwords or credit cards on unencrypted HTTP pages.");
        }

        // Extract host for further analysis
        String host = extractHost(lowerUrl);
        String path = extractPath(lowerUrl);

        // 3. IP Host Check
        if (IP_HOST_PATTERN.matcher(url).find()) {
            indicators.add("IP Address Hostname");
            explanations.add("The URL connects to a raw IP address rather than a domain name. Legitimate companies rarely use raw IPs for user-facing links.");
            score += 45;
            recommendations.add("Do NOT open raw IP links unless you are positive it belongs to a local device you control.");
        }

        // 4. Multiple hyphens check (e.g. secure-login-update-bank.com)
        if (MULTIPLE_DASHES_PATTERN.matcher(url).find()) {
            indicators.add("Suspicious Domain Layout");
            explanations.add("The domain contains multiple consecutive dashes, a typical pattern in typosquatting and spoofed sites.");
            score += 30;
        }

        // 5. Excessive subdomains check (dots count in host, ignore raw IP hosts)
        int dotCount = countDots(host);
        if (dotCount >= 3 && !IP_HOST_PATTERN.matcher(url).find()) {
            indicators.add("Excessive Subdomains");
            explanations.add("The host has multiple nested subdomains (e.g. login.paypal.com.verify.net). Scammers do this to prefix trust brands.");
            score += 35;
            recommendations.add("Always inspect the final part of the domain name (before the first slash) to verify the real parent site.");
        }

        // 6. URL Shortening check
        boolean isShortened = false;
        for (String shortDomain : SHORTENER_DOMAINS) {
            if (host.equals(shortDomain) || host.endsWith("." + shortDomain)) {
                isShortened = true;
                break;
            }
        }
        if (isShortened) {
            indicators.add("Shortened URL service");
            explanations.add("The link is masked using a shortening tool (e.g., bit.ly). This conceals the actual landing page domain.");
            score += 20;
            recommendations.add("Use a URL expander tool to inspect the true landing domain before opening it.");
        }

        // 7. Suspicious characters check
        if (host.contains("@")) {
            indicators.add("Authentication Spoofing (@)");
            explanations.add("The domain includes an '@' character. Browsers treat anything before '@' as user credentials, hiding the real server name.");
            score += 40;
            recommendations.add("Never visit links containing the '@' symbol in the host section.");
        }

        // 8. Phishing path checks
        boolean hasPhishPath = false;
        String matchedPathWord = "";
        for (String pathWord : PHISHING_PATHS) {
            if (path.contains(pathWord)) {
                hasPhishPath = true;
                matchedPathWord = pathWord;
                break;
            }
        }
        if (hasPhishPath) {
            indicators.add("Credential request path");
            explanations.add("The URL path contains phishing-related keywords (e.g. '" + matchedPathWord + "') suggesting a form to capture details.");
            score += 25;
            recommendations.add("Check if the connection has a valid SSL certificate issued to the actual brand before inputting credentials.");
        }

        // Classify Risk Level (Differentiating indicators vs malicious)
        RiskLevel riskLevel = RiskLevel.LOW;
        if (score >= 70) {
            riskLevel = RiskLevel.CRITICAL;
        } else if (score >= 45) {
            riskLevel = RiskLevel.HIGH;
        } else if (score >= 20) {
            riskLevel = RiskLevel.MEDIUM;
        }

        String summary;
        if (indicators.isEmpty()) {
            summary = "No suspicious URL indicators detected.";
        } else {
            summary = "Suspicious indicators detected (" + indicators.size() + " matches).";
        }

        // Explanations synthesis
        StringBuilder whyDangerous = new StringBuilder();
        if (indicators.isEmpty()) {
            whyDangerous.append("The system analyzed the URL's protocol, domain structure, subdomain depth, shortening signatures, and resource paths, and found no suspicious patterns.");
        } else {
            whyDangerous.append("The URL triggered several heuristic safety rules:\n");
            for (int i = 0; i < indicators.size(); i++) {
                whyDangerous.append("• ").append(indicators.get(i)).append(": ").append(explanations.get(i)).append("\n");
            }
        }

        // Recommendations synthesis
        StringBuilder recommendedAction = new StringBuilder();
        if (recommendations.isEmpty()) {
            recommendedAction.append("The URL appears standard. However, always exercise caution when opening links sent from unverified contacts.");
        } else {
            recommendedAction.append("Recommended steps:\n");
            for (int i = 0; i < recommendations.size(); i++) {
                recommendedAction.append("- ").append(recommendations.get(i)).append("\n");
            }
        }

        return new SecurityResult(
                riskLevel,
                score,
                summary,
                System.currentTimeMillis(),
                getName(),
                indicators,
                whyDangerous.toString().trim(),
                recommendedAction.toString().trim()
        );
    }

    private String extractHost(String url) {
        String cleanUrl = url;
        if (cleanUrl.startsWith("http://")) {
            cleanUrl = cleanUrl.substring(7);
        } else if (cleanUrl.startsWith("https://")) {
            cleanUrl = cleanUrl.substring(8);
        }
        
        int slashIndex = cleanUrl.indexOf('/');
        if (slashIndex != -1) {
            cleanUrl = cleanUrl.substring(0, slashIndex);
        }
        
        int portIndex = cleanUrl.indexOf(':');
        if (portIndex != -1) {
            cleanUrl = cleanUrl.substring(0, portIndex);
        }
        
        return cleanUrl;
    }

    private String extractPath(String url) {
        String cleanUrl = url;
        if (cleanUrl.startsWith("http://")) {
            cleanUrl = cleanUrl.substring(7);
        } else if (cleanUrl.startsWith("https://")) {
            cleanUrl = cleanUrl.substring(8);
        }
        
        int slashIndex = cleanUrl.indexOf('/');
        if (slashIndex != -1) {
            return cleanUrl.substring(slashIndex);
        }
        return "";
    }

    private int countDots(String host) {
        int count = 0;
        for (int i = 0; i < host.length(); i++) {
            if (host.charAt(i) == '.') {
                count++;
            }
        }
        return count;
    }
}
