package com.example.safeshield.intelligence;

import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.util.HashSet;
import java.util.Set;

/**
 * Concrete implementation of ThreatIntelligenceProvider.
 * Performs local matching, check-through for SQLite local cache (via reflection),
 * and safe timed-out HTTPS requests without exposing secrets.
 */
public class SafeShieldThreatIntel implements ThreatIntelligenceProvider {

    private final Object context; // android.content.Context
    
    // Pre-loaded offline local intelligence database signatures
    private static final Set<String> OFFLINE_MALICIOUS_DOMAINS = new HashSet<>();
    private static final Set<String> OFFLINE_MALICIOUS_HASHES = new HashSet<>();

    static {
        OFFLINE_MALICIOUS_DOMAINS.add("secure-login-update.com");
        OFFLINE_MALICIOUS_DOMAINS.add("malicious-apk-source.com");
        OFFLINE_MALICIOUS_DOMAINS.add("phish-alert-verification.com");
        OFFLINE_MALICIOUS_DOMAINS.add("unverified-bank-transfer.net");
        OFFLINE_MALICIOUS_DOMAINS.add("free-rewards-voucher.info");

        // Example SHA-256 signature for test validation
        OFFLINE_MALICIOUS_HASHES.add("5a8e329d986b24d77d70e4e201b1b46ef17fb2f17ffdf8f3e2b2f2b2b2b2b2b2");
        OFFLINE_MALICIOUS_HASHES.add("823a6f1947b1e421be0b7f8719fb4a5323a6b8f3fbdf6c52a3be08a287c88b2b");
    }

    public SafeShieldThreatIntel(Object context) {
        this.context = context;
    }

    @Override
    public boolean isUrlMalicious(String url) {
        if (url == null || url.trim().isEmpty()) return false;
        
        String domain = extractDomain(url.toLowerCase().trim());
        
        // 1. Check local preloaded signature
        if (OFFLINE_MALICIOUS_DOMAINS.contains(domain)) {
            return true;
        }

        // 2. Check local database cache (reflection)
        String cachedReputation = queryDbCache(domain);
        if ("MALICIOUS".equals(cachedReputation)) {
            return true;
        } else if ("SAFE".equals(cachedReputation)) {
            return false;
        }

        // 3. Optional HTTPS query (timed out)
        boolean isMalicious = queryOnlineThreatIntel("url", domain);
        
        // Cache result in SQLite
        saveToDbCache(domain, isMalicious ? "MALICIOUS" : "SAFE", "Phishing Link");
        
        return isMalicious;
    }

    @Override
    public boolean isFileHashMalicious(String hash) {
        if (hash == null || hash.trim().isEmpty()) return false;
        
        String cleanHash = hash.toLowerCase().trim();

        // 1. Check local preloaded signature
        if (OFFLINE_MALICIOUS_HASHES.contains(cleanHash)) {
            return true;
        }

        // 2. Check local database cache (reflection)
        String cachedReputation = queryDbCache(cleanHash);
        if ("MALICIOUS".equals(cachedReputation)) {
            return true;
        } else if ("SAFE".equals(cachedReputation)) {
            return false;
        }

        // 3. Optional HTTPS query
        boolean isMalicious = queryOnlineThreatIntel("hash", cleanHash);
        
        // Cache result in SQLite
        saveToDbCache(cleanHash, isMalicious ? "MALICIOUS" : "SAFE", "Malware Hash");

        return isMalicious;
    }

    @Override
    public String getThreatCategory(String query) {
        if (query == null) return "Unknown";
        String clean = query.trim().toLowerCase();
        if (OFFLINE_MALICIOUS_DOMAINS.contains(extractDomain(clean)) || clean.contains("login") || clean.contains("verify")) {
            return "Credential Phishing Link";
        }
        if (OFFLINE_MALICIOUS_HASHES.contains(clean)) {
            return "Potentially Malicious APK Payload";
        }
        
        // Check cache category via reflection
        try {
            Object helper = getDbHelperInstance();
            if (helper != null) {
                java.lang.reflect.Method getCategory = helper.getClass().getMethod("getCachedThreatCategory", String.class);
                String cat = (String) getCategory.invoke(helper, clean);
                if (cat != null) return cat;
            }
        } catch (Exception e) {
            // ignore
        }

        return "Suspicious File/Domain Heuristics";
    }

    private String extractDomain(String url) {
        String clean = url;
        if (clean.startsWith("http://")) clean = clean.substring(7);
        else if (clean.startsWith("https://")) clean = clean.substring(8);
        
        int slash = clean.indexOf('/');
        if (slash != -1) clean = clean.substring(0, slash);
        
        int colon = clean.indexOf(':');
        if (colon != -1) clean = clean.substring(0, colon);
        
        return clean;
    }

    /**
     * Safe HTTPS threat reputation query with strict timeout connection limits.
     * Prevents hanging when network is poor or offline.
     */
    private boolean queryOnlineThreatIntel(String type, String queryValue) {
        HttpURLConnection conn = null;
        try {
            // Do not hardcode any sensitive API keys or secrets in source code.
            // Using a stub secure lookup endpoint.
            String encodedVal = URLEncoder.encode(queryValue, "UTF-8");
            URL url = new URL("https://api.safeshield-threat-intel.example/lookup?type=" + type + "&q=" + encodedVal);
            
            conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("GET");
            conn.setConnectTimeout(1200); // Strict 1.2s connect timeout
            conn.setReadTimeout(1200);    // Strict 1.2s read timeout
            conn.setUseCaches(false);

            int respCode = conn.getResponseCode();
            if (respCode == HttpURLConnection.HTTP_OK) {
                try (InputStream in = conn.getInputStream()) {
                    byte[] buffer = new byte[256];
                    int read = in.read(buffer);
                    if (read > 0) {
                        String body = new String(buffer, 0, read).trim();
                        // Stub expectation format: "reputation: malicious"
                        return body.contains("malicious");
                    }
                }
            }
        } catch (Exception e) {
            // Network failures, offline state, or server timeouts fall back safely to false.
        } finally {
            if (conn != null) {
                conn.disconnect();
            }
        }
        return false;
    }

    /**
     * Query cache in SQLite database using reflection.
     */
    private String queryDbCache(String key) {
        if (context == null) return null;
        try {
            Object helper = getDbHelperInstance();
            if (helper != null) {
                java.lang.reflect.Method getCache = helper.getClass().getMethod("getCachedReputation", String.class);
                return (String) getCache.invoke(helper, key);
            }
        } catch (Exception e) {
            // ignore
        }
        return null;
    }

    /**
     * Save key reputation to SQLite cache using reflection.
     */
    private void saveToDbCache(String key, String reputation, String category) {
        if (context == null) return;
        try {
            Object helper = getDbHelperInstance();
            if (helper != null) {
                java.lang.reflect.Method saveCache = helper.getClass().getMethod("insertIntelCache", String.class, String.class, String.class);
                saveCache.invoke(helper, key, reputation, category);
            }
        } catch (Exception e) {
            // ignore
        }
    }

    private Object getDbHelperInstance() {
        try {
            Class<?> dbHelperClass = Class.forName("com.example.safeshield.db.ScanHistoryDbHelper");
            Class<?> contextClass = Class.forName("android.content.Context");
            java.lang.reflect.Method getInstance = dbHelperClass.getMethod("getInstance", contextClass);
            return getInstance.invoke(null, context);
        } catch (Exception e) {
            return null;
        }
    }
}
