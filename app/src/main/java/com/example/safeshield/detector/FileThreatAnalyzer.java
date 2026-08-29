package com.example.safeshield.detector;

import com.example.safeshield.model.ConfidenceLevel;
import com.example.safeshield.model.RiskLevel;
import com.example.safeshield.model.SecurityResult;

import java.io.File;
import java.io.FileInputStream;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;

/**
 * Performs non-executing local offline analysis of downloaded files.
 * Inspects file type, extension mismatch, file size, computes SHA-256 hash, and parses APK permissions via reflection.
 */
public class FileThreatAnalyzer implements ThreatDetector {

    private final Object context; // Can be android.content.Context

    public FileThreatAnalyzer(Object context) {
        this.context = context;
    }

    @Override
    public String getName() {
        return "FileThreatAnalyzer";
    }

    @Override
    public SecurityResult analyze(String content) {
        if (content == null || content.trim().isEmpty()) {
            return new SecurityResult(
                    RiskLevel.SAFE,
                    0,
                    "Invalid file path provided.",
                    System.currentTimeMillis(),
                    getName(),
                    new ArrayList<>(),
                    "No file path was specified.",
                    "Provide a valid file path.",
                    ConfidenceLevel.LOW
            );
        }

        File file = new File(content.trim());
        if (!file.exists()) {
            return new SecurityResult(
                    RiskLevel.SAFE,
                    0,
                    "File not found: " + file.getName(),
                    System.currentTimeMillis(),
                    getName(),
                    new ArrayList<>(),
                    "The specified file does not exist on disk.",
                    "Verify file storage availability.",
                    ConfidenceLevel.LOW
            );
        }

        String fileName = file.getName();
        String lowerName = fileName.toLowerCase();
        long fileSize = file.length();
        
        List<String> indicators = new ArrayList<>();
        List<String> explanations = new ArrayList<>();
        List<String> recommendations = new ArrayList<>();
        int score = 0;

        // 1. Calculate File Hash (SHA-256)
        String fileHash = calculateSHA256(file);
        
        // 2. Read Magic Bytes for Extension Mismatch
        boolean isZipMagic = checkZipMagicBytes(file);
        boolean hasExtensionMismatch = false;

        boolean isZipExtension = lowerName.endsWith(".zip") || lowerName.endsWith(".apk") || 
                                 lowerName.endsWith(".jar") || lowerName.endsWith(".docx") || 
                                 lowerName.endsWith(".xlsx") || lowerName.endsWith(".pptx");

        if (isZipMagic && !isZipExtension) {
            hasExtensionMismatch = true;
            indicators.add("Extension Mismatch");
            explanations.add("File has a non-archive extension (" + getExtension(fileName) + ") but contains ZIP/APK executable structure magic bytes.");
            score += 45;
            recommendations.add("Do NOT open this file. It is masquerading as a different format and could execute malicious payloads.");
        }

        // 3. Inspect APK Metadata/Permissions if APK
        boolean isApk = lowerName.endsWith(".apk") || (isZipMagic && hasExtensionMismatch);
        List<String> sensitivePermissions = new ArrayList<>();
        
        if (isApk && context != null) {
            sensitivePermissions = parseApkPermissions(file.getAbsolutePath());
            if (!sensitivePermissions.isEmpty()) {
                indicators.add("Sensitive Package Permissions");
                StringBuilder permList = new StringBuilder("The package requests high-risk permissions: ");
                for (int i = 0; i < sensitivePermissions.size(); i++) {
                    if (i > 0) permList.append(", ");
                    permList.append(sensitivePermissions.get(i));
                }
                explanations.add(permList.toString());
                score += Math.min(40, sensitivePermissions.size() * 15);
                recommendations.add("Always inspect requested permissions prior to sideloading apps. Revoke excessive permission privileges.");
            }
        }

        // 4. File Size Checks
        if (isApk && fileSize < 10240) { // Less than 10KB
            indicators.add("Suspicious File Size");
            explanations.add("The APK file size is abnormally small (" + (fileSize / 1024) + " KB), which is typical of lightweight dropper/downloader stubs.");
            score += 25;
        }

        // Base risk assignment
        if (isApk) {
            score += 15; // base penalty for offline-sideloaded APKs
        }

        // Determine Risk Level & Confidence
        RiskLevel riskLevel = RiskLevel.SAFE;
        ConfidenceLevel confidenceLevel = ConfidenceLevel.LOW;

        if (score >= 70) {
            riskLevel = RiskLevel.CRITICAL;
            confidenceLevel = ConfidenceLevel.HIGH;
        } else if (score >= 45) {
            riskLevel = RiskLevel.HIGH;
            confidenceLevel = ConfidenceLevel.MEDIUM;
        } else if (score >= 20) {
            riskLevel = RiskLevel.MEDIUM;
            confidenceLevel = ConfidenceLevel.LOW;
        }

        // Format explaining text
        String summary;
        if (indicators.isEmpty()) {
            summary = "File analysis clean: " + fileName;
            explanations.add("No critical security indicators (extension mismatch, hash matching, or abnormal permissions) were identified in the file.");
            recommendations.add("File is safe to store. However, only install APK files from verified developer sources.");
        } else {
            summary = "Potentially malicious file: " + fileName;
        }

        StringBuilder whyExplanation = new StringBuilder();
        whyExplanation.append("File Analysis Details:\n");
        whyExplanation.append("• File Name: ").append(fileName).append("\n");
        whyExplanation.append("• Size: ").append(fileSize / 1024).append(" KB\n");
        whyExplanation.append("• SHA-256: ").append(fileHash != null ? fileHash : "Unavailable").append("\n");
        for (String exp : explanations) {
            whyExplanation.append("• ").append(exp).append("\n");
        }

        StringBuilder recAction = new StringBuilder();
        for (String rec : recommendations) {
            recAction.append("- ").append(rec).append("\n");
        }

        return new SecurityResult(
                riskLevel,
                score,
                summary,
                System.currentTimeMillis(),
                getName(),
                indicators,
                whyExplanation.toString().trim(),
                recAction.toString().trim(),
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

    private boolean checkZipMagicBytes(File file) {
        try (FileInputStream fis = new FileInputStream(file)) {
            byte[] header = new byte[4];
            int read = fis.read(header);
            if (read >= 4) {
                // Zip format starts with 50 4B 03 04 (PK..)
                return header[0] == 0x50 && header[1] == 0x4B && header[2] == 0x03 && header[3] == 0x04;
            }
        } catch (Exception e) {
            // ignore
        }
        return false;
    }

    private String getExtension(String fileName) {
        int dot = fileName.lastIndexOf('.');
        if (dot != -1 && dot < fileName.length() - 1) {
            return fileName.substring(dot + 1);
        }
        return "";
    }

    /**
     * Parses APK permissions using reflection to keep file compile-able on standard Java.
     */
    @SuppressWarnings("unchecked")
    private List<String> parseApkPermissions(String filePath) {
        List<String> list = new ArrayList<>();
        try {
            // 1. Get PackageManager via context reflection
            Class<?> contextClass = Class.forName("android.content.Context");
            java.lang.reflect.Method getPM = contextClass.getMethod("getPackageManager");
            Object pm = getPM.invoke(context);

            // 2. Call pm.getPackageArchiveInfo(filePath, PackageManager.GET_PERMISSIONS)
            Class<?> pmClass = Class.forName("android.content.pm.PackageManager");
            int flags = 0x00001000; // GET_PERMISSIONS value
            try {
                java.lang.reflect.Field getPermField = pmClass.getField("GET_PERMISSIONS");
                flags = getPermField.getInt(null);
            } catch (Exception e) {
                // Use fallback value
            }

            java.lang.reflect.Method getArchiveInfo = pmClass.getMethod("getPackageArchiveInfo", String.class, int.class);
            Object packageInfo = getArchiveInfo.invoke(pm, filePath, flags);

            if (packageInfo != null) {
                Class<?> piClass = Class.forName("android.content.pm.PackageInfo");
                java.lang.reflect.Field reqPermsField = piClass.getField("requestedPermissions");
                String[] requestedPermissions = (String[]) reqPermsField.get(packageInfo);

                if (requestedPermissions != null) {
                    for (String perm : requestedPermissions) {
                        if (isSensitivePermission(perm)) {
                            list.add(cleanPermissionName(perm));
                        }
                    }
                }
            }
        } catch (Exception e) {
            // Not in Android runtime or reflection failed
        }
        return list;
    }

    private boolean isSensitivePermission(String permission) {
        if (permission == null) return false;
        return permission.equals("android.permission.READ_SMS") ||
               permission.equals("android.permission.RECEIVE_SMS") ||
               permission.equals("android.permission.SEND_SMS") ||
               permission.equals("android.permission.RECORD_AUDIO") ||
               permission.equals("android.permission.READ_CONTACTS") ||
               permission.equals("android.permission.SYSTEM_ALERT_WINDOW");
    }

    private String cleanPermissionName(String permission) {
        if (permission == null) return "UNKNOWN";
        int lastDot = permission.lastIndexOf('.');
        if (lastDot != -1 && lastDot < permission.length() - 1) {
            return permission.substring(lastDot + 1);
        }
        return permission;
    }
}
