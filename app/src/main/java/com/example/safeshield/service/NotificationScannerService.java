package com.example.safeshield.service;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.os.Bundle;
import android.service.notification.NotificationListenerService;
import android.service.notification.StatusBarNotification;

import androidx.core.app.NotificationCompat;
import androidx.core.app.NotificationManagerCompat;

import com.example.safeshield.R;
import com.example.safeshield.db.ScanHistoryDbHelper;
import com.example.safeshield.detector.AdvancedRiskEngine;
import com.example.safeshield.model.RiskLevel;
import com.example.safeshield.model.SecurityResult;
import com.example.safeshield.security.SecurityManager;

import java.util.ArrayList;
import java.util.List;

import android.util.Log;

public class NotificationScannerService extends NotificationListenerService {

    private static final String TAG = "SafeShield";
    private static final String CHANNEL_ID = "safeshield_warnings";
    private static final int NOTIFICATION_ID = 999;

    private static NotificationScannerService instance;

    public static NotificationScannerService getInstance() {
        return instance;
    }
    
    // In-memory cache of recent message hashes to prevent scanning duplicates
    private static final List<Integer> recentMessageHashes = new ArrayList<>();
    private static final int CACHE_SIZE_LIMIT = 20;

    public enum MonitorState {
        CONNECTING,
        ACTIVE,
        DISCONNECTED,
        PERMISSION_REQUIRED,
        ERROR
    }

    private AdvancedRiskEngine riskEngine;
    private ScanHistoryDbHelper dbHelper;
    private static boolean isConnected = false;
    private static boolean isDisconnected = false;
    private static int reconnectAttempts = 0;
    private static final int MAX_RECONNECT_ATTEMPTS = 3;

    public static boolean isServiceConnected() {
        return instance != null && isConnected;
    }

    public static boolean isServiceDisconnected() {
        return isDisconnected;
    }

    public static MonitorState getMonitorState(Context context) {
        if (context == null) return MonitorState.ERROR;
        try {
            boolean isAccessGranted = isNotificationAccessGranted(context);
            if (!isAccessGranted) {
                return MonitorState.PERMISSION_REQUIRED;
            }
            if (isServiceConnected()) {
                return MonitorState.ACTIVE;
            }
            if (isServiceDisconnected()) {
                return MonitorState.DISCONNECTED;
            }
            return MonitorState.CONNECTING;
        } catch (Exception e) {
            Log.e(TAG, "Error determining monitor state: " + e.getMessage());
            return MonitorState.ERROR;
        }
    }

    public static void toggleNotificationListenerService(Context context) {
        try {
            android.content.ComponentName componentName = new android.content.ComponentName(context, NotificationScannerService.class);
            android.content.pm.PackageManager pm = context.getPackageManager();
            pm.setComponentEnabledSetting(componentName,
                    android.content.pm.PackageManager.COMPONENT_ENABLED_STATE_DISABLED,
                    android.content.pm.PackageManager.DONT_KILL_APP);
            pm.setComponentEnabledSetting(componentName,
                    android.content.pm.PackageManager.COMPONENT_ENABLED_STATE_ENABLED,
                    android.content.pm.PackageManager.DONT_KILL_APP);
            Log.d(TAG, "Toggled NotificationListenerService component settings successfully.");
        } catch (Exception e) {
            Log.e(TAG, "Failed to toggle listener service component: " + e.getMessage());
        }
    }

    public static boolean isNotificationAccessGranted(Context context) {
        try {
            return NotificationManagerCompat.getEnabledListenerPackages(context)
                    .contains(context.getPackageName());
        } catch (Exception e) {
            Log.e(TAG, "Error checking permission: " + e.getMessage());
            return false;
        }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        instance = this;
        riskEngine = new AdvancedRiskEngine(getApplicationContext());
        dbHelper = ScanHistoryDbHelper.getInstance(getApplicationContext());
        createNotificationChannel();
        Log.d(TAG, "NotificationScannerService Created");
    }

    @Override
    public void onListenerConnected() {
        super.onListenerConnected();
        isConnected = true;
        isDisconnected = false;
        reconnectAttempts = 0;
        Log.d(TAG, "NotificationListenerService Connected");
        notifyStateChanged();
    }

    @Override
    public void onListenerDisconnected() {
        super.onListenerDisconnected();
        isConnected = false;
        isDisconnected = true;
        Log.e(TAG, "NotificationListenerService Disconnected");
        notifyStateChanged();
        attemptReconnection();
    }

    private void attemptReconnection() {
        if (reconnectAttempts < MAX_RECONNECT_ATTEMPTS) {
            reconnectAttempts++;
            Log.d(TAG, "Attempting reconnection " + reconnectAttempts + "/" + MAX_RECONNECT_ATTEMPTS);
            new android.os.Handler(android.os.Looper.getMainLooper()).postDelayed(() -> {
                if (!isConnected && Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                    try {
                        Log.d(TAG, "Requesting rebind from disconnected state...");
                        requestRebind(new android.content.ComponentName(this, NotificationScannerService.class));
                    } catch (Exception e) {
                        Log.e(TAG, "Error during rebind attempt: " + e.getMessage());
                    }
                }
            }, 2000);
        } else {
            Log.w(TAG, "Max reconnect attempts reached. Reconnection aborted.");
        }
    }

    private void notifyStateChanged() {
        try {
            Intent intent = new Intent("com.example.safeshield.MONITOR_STATE_CHANGED");
            sendBroadcast(intent);
        } catch (Exception e) {
            Log.e(TAG, "Error sending state change broadcast: " + e.getMessage());
        }
    }

    @Override
    public void onNotificationRemoved(StatusBarNotification sbn) {
        super.onNotificationRemoved(sbn);
        Log.d(TAG, "Notification removed from package: " + sbn.getPackageName());
    }

    @Override
    public void onDestroy() {
        super.onDestroy();
        isConnected = false;
        isDisconnected = true;
        instance = null;
        Log.d(TAG, "NotificationScannerService Destroyed");
        notifyStateChanged();
    }

    @Override
    public void onNotificationPosted(StatusBarNotification sbn) {
        String packageName = sbn.getPackageName();
        Log.d(TAG, "Received notification from package: " + packageName);

        // 1. Skip if protection paused
        if (!SecurityManager.getInstance().isProtectionActive()) {
            Log.d(TAG, "Scan skipped: Protection is not active.");
            return;
        }

        // 2. Ignore notifications from our own app
        if (packageName == null || packageName.equals(getPackageName())) {
            Log.d(TAG, "Scan skipped: Notification is from our own app.");
            return;
        }

        Notification notification = sbn.getNotification();
        if (notification == null || notification.extras == null) {
            Log.d(TAG, "Scan skipped: Notification or extras is null.");
            return;
        }

        // 3. Extract text content
        CharSequence textChar = notification.extras.getCharSequence(Notification.EXTRA_TEXT);
        if (textChar == null) {
            Log.d(TAG, "Scan skipped: EXTRA_TEXT is null.");
            return;
        }
        
        String text = textChar.toString().trim();
        if (text.isEmpty()) {
            Log.d(TAG, "Scan skipped: Text is empty.");
            return;
        }

        Log.d(TAG, "Scanned Text: " + text);

        // 4. Duplicate Check
        int textHash = text.hashCode();
        synchronized (recentMessageHashes) {
            if (recentMessageHashes.contains(textHash)) {
                Log.d(TAG, "Scan skipped: Duplicate notification text.");
                return; // Already audited recently
            }
            if (recentMessageHashes.size() >= CACHE_SIZE_LIMIT) {
                recentMessageHashes.remove(0);
            }
            recentMessageHashes.add(textHash);
        }

        // 5. Run advanced risk analysis
        SecurityResult result = riskEngine.analyze(text, "Notification (" + packageName + ")");
        Log.d(TAG, "Scan Result - Score: " + result.getRiskScore() + ", Level: " + result.getRiskLevel());

        // 6. Check if threat meets warning threshold based on security policy
        android.content.SharedPreferences prefs = getSharedPreferences("safeshield_settings", MODE_PRIVATE);
        String policy = prefs.getString("security_policy", "STANDARD");
        boolean isStrict = "STRICT".equalsIgnoreCase(policy) || prefs.getBoolean("strict_mode", false);
        int threshold = isStrict ? 25 : 45;

        // Custom policy check: if CUSTOM policy, check if Notification scanner toggle is enabled
        boolean isCustomEnabled = true;
        if ("CUSTOM".equalsIgnoreCase(policy)) {
            isCustomEnabled = prefs.getBoolean("custom_scan_notifications", true);
            int savedThreshold = prefs.getInt("custom_risk_threshold", com.example.safeshield.utils.ThresholdValidator.DEFAULT_THRESHOLD);
            threshold = com.example.safeshield.utils.ThresholdValidator.validate(savedThreshold);
        }

        if (isCustomEnabled && result.getRiskLevel() != RiskLevel.SAFE && result.getRiskScore() >= threshold) {
            Log.d(TAG, "Threat score " + result.getRiskScore() + " meets threshold (" + threshold + "). Triggering alert.");
            // Auto-log to offline scan history
            dbHelper.insertScan("Background Notification", result);
            
            // Post heads-up alert to user
            sendWarningNotification(text, result);
        } else {
            Log.d(TAG, "Threat score below threshold or scanner disabled. No alert triggered.");
        }
    }

    private void sendWarningNotification(String originalText, SecurityResult result) {
        // Build Intent to open ScanResult screen directly in MainActivity
        Intent intent = new Intent(this, com.example.safeshield.ui.MainActivity.class);
        intent.setAction("com.example.safeshield.ACTION_SHOW_ANALYSIS");
        intent.putExtra("extra_show_analysis", true);
        intent.putExtra("extra_security_result", result);
        intent.putExtra("extra_scanned_text", originalText);
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_SINGLE_TOP);

        int flag = PendingIntent.FLAG_UPDATE_CURRENT;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            flag |= PendingIntent.FLAG_IMMUTABLE;
        }
        
        PendingIntent pendingIntent = PendingIntent.getActivity(this, (int) System.currentTimeMillis(), intent, flag);

        // Color coding for notification based on risk severity
        int colorRes = R.color.text_secondary;
        RiskLevel lvl = result.getRiskLevel();
        if (lvl == RiskLevel.SUSPICIOUS || lvl == RiskLevel.MEDIUM) {
            colorRes = R.color.color_medium;
        } else if (lvl == RiskLevel.DANGEROUS || lvl == RiskLevel.HIGH) {
            colorRes = R.color.color_high;
        } else if (lvl == RiskLevel.CRITICAL) {
            colorRes = R.color.color_critical;
        }

        String warningSubtext = result.getIndicators().isEmpty() 
            ? "Suspicious message patterns noticed."
            : "Suspicious " + String.join(" & ", result.getIndicators()) + " detected.";

        NotificationCompat.Builder builder = new NotificationCompat.Builder(this, CHANNEL_ID)
                .setSmallIcon(R.mipmap.ic_launcher) // System launcher logo
                .setContentTitle("🚨 SafeShield Warning")
                .setContentText(lvl.getDisplayName() + " — " + result.getRiskScore() + "/100")
                .setSubText("SafeShield Scanner")
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setDefaults(NotificationCompat.DEFAULT_ALL)
                .setColor(getResources().getColor(colorRes))
                .setAutoCancel(true)
                .setContentIntent(pendingIntent)
                .setStyle(new NotificationCompat.BigTextStyle()
                        .bigText(lvl.getDisplayName() + " — " + result.getRiskScore() + "/100\n\n"
                                + "Suspicious message detected.\n"
                                + warningSubtext))
                // Add view analysis button
                .addAction(R.mipmap.ic_launcher, "View Analysis", pendingIntent);

        NotificationManagerCompat notificationManager = NotificationManagerCompat.from(this);
        
        // Check POST_NOTIFICATIONS permission at runtime check
        try {
            notificationManager.notify((int) System.currentTimeMillis(), builder.build());
        } catch (SecurityException e) {
            // Permission not granted yet, skip rendering notification
        }
    }

    private void createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel channel = new NotificationChannel(
                    CHANNEL_ID,
                    "SafeShield Warnings",
                    NotificationManager.IMPORTANCE_HIGH
            );
            channel.setDescription("Critical warnings when high risk messages or links are detected in notifications.");
            channel.enableVibration(true);
            channel.enableLights(true);
            
            NotificationManager manager = getSystemService(NotificationManager.class);
            if (manager != null) {
                manager.createNotificationChannel(channel);
            }
        }
    }

}
