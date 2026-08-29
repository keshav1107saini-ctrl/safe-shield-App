package com.example.safeshield.service;

import android.accessibilityservice.AccessibilityService;
import android.accessibilityservice.AccessibilityServiceInfo;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.provider.Settings;
import android.text.TextUtils;
import android.util.Log;
import android.view.accessibility.AccessibilityEvent;
import android.view.accessibility.AccessibilityNodeInfo;

import com.example.safeshield.db.ScanHistoryDbHelper;
import com.example.safeshield.detector.AdvancedRiskEngine;
import com.example.safeshield.model.RiskLevel;
import com.example.safeshield.model.SecurityResult;
import com.example.safeshield.ui.ThreatWarningActivity;

import java.util.ArrayList;
import java.util.List;

public class ScreenContentProtectionService extends AccessibilityService {

    private static final String TAG = "SafeShieldAccessibility";
    private static volatile ScreenContentProtectionService instance = null;
    private static volatile boolean isConnected = false;

    private AdvancedRiskEngine riskEngine;
    private ScanHistoryDbHelper dbHelper;
    private long lastAlertTime = 0;
    private long lastScanTimestamp = 0;

    public static boolean isServiceConnected() {
        return instance != null && isConnected;
    }

    public static boolean isRunning() {
        return isServiceConnected();
    }

    /**
     * Checks whether the accessibility service is granted and enabled in Android Settings.
     */
    public static boolean isAccessibilityPermissionGranted(Context context) {
        if (context == null) return false;
        try {
            ComponentName expectedComponentName = new ComponentName(context, ScreenContentProtectionService.class);
            String enabledServicesSetting = Settings.Secure.getString(
                    context.getContentResolver(),
                    Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES
            );
            if (enabledServicesSetting == null) return false;

            TextUtils.SimpleStringSplitter colonSplitter = new TextUtils.SimpleStringSplitter(':');
            colonSplitter.setString(enabledServicesSetting);

            while (colonSplitter.hasNext()) {
                String componentNameString = colonSplitter.next();
                ComponentName enabledName = ComponentName.unflattenFromString(componentNameString);
                if (enabledName != null && enabledName.equals(expectedComponentName)) {
                    return true;
                }
            }
            return false;
        } catch (Exception e) {
            Log.e(TAG, "ERROR checking accessibility permission: " + e.getMessage());
            return false;
        }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        instance = this;
        Log.d(TAG, "Service created");
    }

    @Override
    protected void onServiceConnected() {
        super.onServiceConnected();
        instance = this;
        isConnected = true;
        Log.d(TAG, "Service connected");

        try {
            riskEngine = new AdvancedRiskEngine(getApplicationContext());
            dbHelper = ScanHistoryDbHelper.getInstance(getApplicationContext());
        } catch (Exception e) {
            Log.e(TAG, "ERROR initializing components in onServiceConnected: " + e.getMessage(), e);
        }

        try {
            AccessibilityServiceInfo info = getServiceInfo();
            if (info != null) {
                info.feedbackType = AccessibilityServiceInfo.FEEDBACK_GENERIC;
                info.eventTypes = AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED | AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED;
                info.flags = AccessibilityServiceInfo.DEFAULT |
                        AccessibilityServiceInfo.FLAG_INCLUDE_NOT_IMPORTANT_VIEWS |
                        AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS |
                        AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS;
                info.notificationTimeout = 100;
                setServiceInfo(info);
            }
        } catch (Exception e) {
            Log.e(TAG, "ERROR configuring service info: " + e.getMessage());
        }

        // Broadcast state change to update dashboard and settings UI
        sendStateBroadcast();
    }

    @Override
    public void onAccessibilityEvent(AccessibilityEvent event) {
        if (!isServiceConnected() || event == null) {
            return;
        }

        Log.d(TAG, "Event received");

        SharedPreferences prefs = getSharedPreferences("safeshield_settings", MODE_PRIVATE);
        String state = prefs.getString("screen_protection_state", "OFF");
        boolean isMasterActive = com.example.safeshield.security.SecurityManager.getInstance().isProtectionActive();

        // 1. Check Master Protection Shield
        if (!isMasterActive) {
            Log.d(TAG, "Analysis paused (master protection inactive)");
            return;
        }

        // 2. Check Screen Protection state: Pause
        if ("PAUSE".equalsIgnoreCase(state)) {
            Log.d(TAG, "Analysis paused");
            return;
        }

        // 3. Check Screen Protection state: Off or unconfigured
        if (!"ENABLED".equalsIgnoreCase(state)) {
            Log.d(TAG, "Analysis disabled");
            return;
        }

        int eventType = event.getEventType();
        if (eventType != AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED &&
            eventType != AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED) {
            return;
        }

        // Rate limiting: at most 1 screen scan per 1000ms
        long now = System.currentTimeMillis();
        if (now - lastScanTimestamp < 1000) {
            return;
        }
        lastScanTimestamp = now;

        try {
            AccessibilityNodeInfo rootNode = getRootInActiveWindow();
            if (rootNode == null) {
                return;
            }

            // Exclude SafeShield itself from scan
            CharSequence packageName = rootNode.getPackageName();
            if (packageName != null && getPackageName().contentEquals(packageName)) {
                return;
            }

            // Lightweight and safe node text extraction
            List<String> extractedTexts = new ArrayList<>();
            extractTextSafely(rootNode, extractedTexts, 0, 25);

            if (!extractedTexts.isEmpty() && riskEngine != null) {
                for (String text : extractedTexts) {
                    processExtractedText(text);
                }
            }
        } catch (Exception e) {
            Log.e(TAG, "ERROR during event processing: " + e.getMessage(), e);
        }
    }

    private void extractTextSafely(AccessibilityNodeInfo node, List<String> result, int currentDepth, int maxNodes) {
        if (node == null || currentDepth > 8 || result.size() >= maxNodes) {
            return;
        }

        try {
            CharSequence text = node.getText();
            if (text != null && text.length() > 15 && text.length() < 500) {
                String content = text.toString().trim();
                if (!content.isEmpty()) {
                    result.add(content);
                }
            }

            int childCount = node.getChildCount();
            for (int i = 0; i < childCount; i++) {
                if (result.size() >= maxNodes) break;
                AccessibilityNodeInfo child = node.getChild(i);
                if (child != null) {
                    extractTextSafely(child, result, currentDepth + 1, maxNodes);
                }
            }
        } catch (Exception e) {
            Log.e(TAG, "ERROR extracting node text: " + e.getMessage());
        }
    }

    private void processExtractedText(String content) {
        if (content == null || content.length() < 15) return;
        long now = System.currentTimeMillis();
        if (now - lastAlertTime < 15000) {
            return; // 15-second debounce between threat alert overlays
        }

        try {
            SecurityResult result = riskEngine.analyze(content, "Screen Content");
            if (result != null) {
                RiskLevel risk = result.getRiskLevel();
                if (risk == RiskLevel.CRITICAL || risk == RiskLevel.HIGH || risk == RiskLevel.DANGEROUS) {
                    lastAlertTime = now;
                    Log.d(TAG, "Screen scan flagged high risk: " + result.getRiskScore() + "/100");

                    if (dbHelper != null) {
                        dbHelper.insertScan("Screen Content Audit", result);
                    }
                    triggerThreatWarning(content, result);
                }
            }
        } catch (Exception e) {
            Log.e(TAG, "ERROR analyzing screen content: " + e.getMessage(), e);
        }
    }

    private void triggerThreatWarning(String matchedText, SecurityResult result) {
        try {
            Intent intent = new Intent(this, ThreatWarningActivity.class);
            intent.putExtra("extra_title", "⚠️ Screen Threat Flagged");
            intent.putExtra("extra_scanned_text", matchedText);
            intent.putExtra("extra_security_result", result);
            intent.setFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_SINGLE_TOP);
            startActivity(intent);
        } catch (Exception e) {
            Log.e(TAG, "ERROR launching threat warning activity: " + e.getMessage(), e);
        }
    }

    @Override
    public void onInterrupt() {
        Log.d(TAG, "Screen Content Monitor Interrupted");
    }

    @Override
    public boolean onUnbind(Intent intent) {
        isConnected = false;
        instance = null;
        Log.d(TAG, "Service disconnected");
        sendStateBroadcast();
        return super.onUnbind(intent);
    }

    @Override
    public void onDestroy() {
        isConnected = false;
        instance = null;
        Log.d(TAG, "Service disconnected");
        sendStateBroadcast();
        super.onDestroy();
    }

    private void sendStateBroadcast() {
        try {
            Intent updateIntent = new Intent("com.example.safeshield.MONITOR_STATE_CHANGED");
            sendBroadcast(updateIntent);
        } catch (Exception e) {
            Log.e(TAG, "ERROR sending monitor state broadcast: " + e.getMessage());
        }
    }
}
