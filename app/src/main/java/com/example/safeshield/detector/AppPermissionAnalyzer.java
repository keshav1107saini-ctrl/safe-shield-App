package com.example.safeshield.detector;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.PermissionInfo;

import com.example.safeshield.model.RiskLevel;
import com.example.safeshield.model.SecurityResult;

import java.util.ArrayList;
import java.util.List;

public class AppPermissionAnalyzer implements ThreatDetector {

    private final Context context;

    public AppPermissionAnalyzer(Context context) {
        this.context = context.getApplicationContext();
    }

    @Override
    public String getName() {
        return "AppPermissionAnalyzer";
    }

    @Override
    public SecurityResult analyze(String content) {
        if (content == null || content.trim().isEmpty()) {
            return new SecurityResult(
                    RiskLevel.LOW,
                    0,
                    "Invalid package name provided.",
                    System.currentTimeMillis(),
                    getName(),
                    new ArrayList<>(),
                    "No app package name was specified.",
                    "Provide a valid package name.");
        }

        String packageName = content.trim();
        PackageManager pm = context.getPackageManager();

        try {
            PackageInfo packageInfo = pm.getPackageInfo(packageName, PackageManager.GET_PERMISSIONS);
            ApplicationInfo appInfo = pm.getApplicationInfo(packageName, 0);
            String appName = pm.getApplicationLabel(appInfo).toString();

            String[] requestedPermissions = packageInfo.requestedPermissions;
            List<String> sensitivePermissions = new ArrayList<>();
            List<String> explanations = new ArrayList<>();
            List<String> recommendations = new ArrayList<>();

            if (requestedPermissions != null) {
                for (String perm : requestedPermissions) {
                    String explanation = getPermissionExplanation(perm);
                    if (explanation != null) {
                        sensitivePermissions.add(cleanPermissionName(perm));
                        explanations.add(explanation);
                    }
                }
            }

            // Risk Scoring based on count of sensitive permissions
            int score = sensitivePermissions.size() * 20;
            if (score > 100)
                score = 100;

            RiskLevel riskLevel = RiskLevel.LOW;
            if (sensitivePermissions.size() >= 3) {
                riskLevel = RiskLevel.CRITICAL;
            } else if (sensitivePermissions.size() == 2) {
                riskLevel = RiskLevel.HIGH;
            } else if (sensitivePermissions.size() == 1) {
                riskLevel = RiskLevel.MEDIUM;
            }

            String summary = appName + " requests " + sensitivePermissions.size() + " sensitive permission(s).";

            // Build WHY explanation
            StringBuilder whyDangerous = new StringBuilder();
            if (sensitivePermissions.isEmpty()) {
                whyDangerous
                        .append("No highly sensitive permissions were requested. The app uses standard, safe APIs.");
            } else {
                whyDangerous.append("The application requests access to the following sensitive components:\n");
                for (int i = 0; i < sensitivePermissions.size(); i++) {
                    whyDangerous.append("• ").append(sensitivePermissions.get(i)).append(": ")
                            .append(explanations.get(i)).append("\n");
                }
            }

            // Build RECOMMENDATION
            StringBuilder recommendedAction = new StringBuilder();
            if (sensitivePermissions.isEmpty()) {
                recommendedAction.append("This app requests standard permissions. No security review is necessary.");
            } else {
                recommendedAction.append("Recommended steps:\n");
                recommendedAction.append(
                        "- Verify if these permissions match the app's primary features (e.g., does a calculator need SMS?).\n");
                recommendedAction.append(
                        "- You can restrict individual permissions in Android system settings: App Info -> Permissions.");
            }

            return new SecurityResult(
                    riskLevel,
                    score,
                    summary,
                    System.currentTimeMillis(),
                    getName(),
                    sensitivePermissions,
                    whyDangerous.toString().trim(),
                    recommendedAction.toString().trim());

        } catch (PackageManager.NameNotFoundException e) {
            return new SecurityResult(
                    RiskLevel.LOW,
                    0,
                    "Package not found: " + packageName,
                    System.currentTimeMillis(),
                    getName(),
                    new ArrayList<>(),
                    "The requested package " + packageName + " is not installed on this device.",
                    "Verify the package name and try again.");
        }
    }

    /**
     * Map a permission string to a clear, portfolio-ready security explanation.
     */
    public static String getPermissionExplanation(String permission) {
        switch (permission) {
            case "android.permission.READ_SMS":
                return "Allows reading SMS messages. Scammers exploit this to spy on one-time OTP passwords or secure financial alerts.";
            case "android.permission.RECEIVE_SMS":
                return "Allows intercepting SMS messages before you see them. Often used to capture background two-factor auth keys.";
            case "android.permission.SEND_SMS":
                return "Allows sending SMS without user confirmation. Malicious apps use this to subscribe to expensive premium billing lines.";
            case "android.permission.RECORD_AUDIO":
                return "Allows recording audio through the microphone. Could compromise ambient privacy by recording offline conversations.";
            case "android.permission.READ_CONTACTS":
                return "Allows access to your contact list. Scammers harvest contact details to launch phishing campaigns against your friends.";
            case "android.permission.WRITE_CONTACTS":
                return "Allows editing contacts. Could be exploited to alter pre-saved numbers or add fake support numbers.";
            case "android.permission.CAMERA":
                return "Allows accessing the camera to take pictures/videos, enabling potential spyware recording without active viewfinders.";
            case "android.permission.ACCESS_FINE_LOCATION":
                return "Allows tracking precise physical GPS location, violating geographic privacy.";
            case "android.permission.ACCESS_COARSE_LOCATION":
                return "Allows tracking approximate location using cell towers or nearby WiFi networks.";
            case "android.permission.READ_CALL_LOG":
                return "Allows viewing caller history, exposing sensitive relationship links and calling patterns.";
            case "android.permission.WRITE_CALL_LOG":
                return "Allows changing call history, which can hide trace files or disguise communications.";
            case "android.permission.SYSTEM_ALERT_WINDOW":
                return "Allows displaying overlays on top of other apps. phishing overlays use this to hijack text fields.";
            default:
                return null; // Return null for standard non-threat-sensitive permissions
        }
    }

    private String cleanPermissionName(String permission) {
        if (permission == null)
            return "UNKNOWN";
        int lastDot = permission.lastIndexOf('.');
        if (lastDot != -1 && lastDot < permission.length() - 1) {
            return permission.substring(lastDot + 1);
        }
        return permission;
    }

    /**
     * Scans all user-installed applications on the device.
     */
    public List<AppInfoSummary> getInstalledApps() {
        List<AppInfoSummary> list = new ArrayList<>();
        PackageManager pm = context.getPackageManager();
        List<ApplicationInfo> apps = pm.getInstalledApplications(PackageManager.GET_META_DATA);

        for (ApplicationInfo app : apps) {
            // Exclude system apps to focus on user-downloaded ones
            if ((app.flags & ApplicationInfo.FLAG_SYSTEM) != 0) {
                continue;
            }

            String label = pm.getApplicationLabel(app).toString();
            String pkgName = app.packageName;

            list.add(new AppInfoSummary(label, pkgName));
        }
        return list;
    }

    public static class AppInfoSummary {
        private final String appName;
        private final String packageName;

        public AppInfoSummary(String appName, String packageName) {
            this.appName = appName;
            this.packageName = packageName;
        }

        public String getAppName() {
            return appName;
        }

        public String getPackageName() {
            return packageName;
        }
    }
}
