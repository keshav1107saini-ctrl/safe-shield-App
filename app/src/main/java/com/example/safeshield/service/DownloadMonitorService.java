package com.example.safeshield.service;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.os.Build;
import android.os.Environment;
import android.os.FileObserver;
import android.os.IBinder;
import android.util.Log;

import androidx.annotation.Nullable;
import androidx.core.app.NotificationCompat;

import com.example.safeshield.R;
import com.example.safeshield.db.ScanHistoryDbHelper;
import com.example.safeshield.detector.AdvancedRiskEngine;
import com.example.safeshield.model.RiskLevel;
import com.example.safeshield.model.SecurityResult;
import com.example.safeshield.ui.ThreatWarningActivity;

import java.io.File;

public class DownloadMonitorService extends Service {

    private static final String TAG = "SafeShieldDownload";
    private static final String CHANNEL_ID = "safeshield_warnings";
    private static final int NOTIFICATION_ID = 888;
    
    private static boolean isRunning = false;

    private FileObserver fileObserver;
    private AdvancedRiskEngine riskEngine;
    private ScanHistoryDbHelper dbHelper;

    public static boolean isRunning() {
        return isRunning;
    }

    @Override
    public void onCreate() {
        super.onCreate();
        riskEngine = new AdvancedRiskEngine(getApplicationContext());
        dbHelper = ScanHistoryDbHelper.getInstance(getApplicationContext());
        createNotificationChannel();
        startDownloadWatcher();
        isRunning = true;
        Log.d(TAG, "Download Monitor Service Created");
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        return START_STICKY;
    }

    @Override
    public void onDestroy() {
        super.onDestroy();
        isRunning = false;
        if (fileObserver != null) {
            fileObserver.stopWatching();
        }
        Log.d(TAG, "Download Monitor Service Destroyed");
    }

    @Nullable
    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    private void startDownloadWatcher() {
        File downloadDir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS);
        if (!downloadDir.exists()) {
            downloadDir.mkdirs();
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            fileObserver = new FileObserver(downloadDir, FileObserver.CREATE | FileObserver.CLOSE_WRITE) {
                @Override
                public void onEvent(int event, @Nullable String path) {
                    if (path != null) {
                        analyzeDownloadedFile(path);
                    }
                }
            };
        } else {
            fileObserver = new FileObserver(downloadDir.getPath(), FileObserver.CREATE | FileObserver.CLOSE_WRITE) {
                @Override
                public void onEvent(int event, @Nullable String path) {
                    if (path != null) {
                        analyzeDownloadedFile(path);
                    }
                }
            };
        }
        fileObserver.startWatching();
        Log.d(TAG, "Watching Downloads directory: " + downloadDir.getAbsolutePath());
    }

    private void analyzeDownloadedFile(String fileName) {
        File downloadDir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS);
        File targetFile = new File(downloadDir, fileName);
        Log.d(TAG, "Analyzing new download file: " + targetFile.getAbsolutePath());

        // 1. Skip if protection paused
        if (!com.example.safeshield.security.SecurityManager.getInstance().isProtectionActive()) {
            Log.d(TAG, "Scan skipped: Protection is not active.");
            return;
        }

        // 2. Perform advanced analysis on file
        SecurityResult result = riskEngine.analyze(targetFile.getAbsolutePath(), "Download");

        // 3. Check policies and custom scan settings
        android.content.SharedPreferences prefs = getSharedPreferences("safeshield_settings", MODE_PRIVATE);
        String policy = prefs.getString("security_policy", "STANDARD");
        boolean isStrict = "STRICT".equalsIgnoreCase(policy) || prefs.getBoolean("strict_mode", false);
        int threshold = isStrict ? 25 : 45;

        boolean isCustomEnabled = true;
        if ("CUSTOM".equalsIgnoreCase(policy)) {
            isCustomEnabled = prefs.getBoolean("custom_scan_downloads", true);
            int savedThreshold = prefs.getInt("custom_risk_threshold", com.example.safeshield.utils.ThresholdValidator.DEFAULT_THRESHOLD);
            threshold = com.example.safeshield.utils.ThresholdValidator.validate(savedThreshold);
        }

        if (isCustomEnabled && result.getRiskLevel() != RiskLevel.SAFE && result.getRiskScore() >= threshold) {
            dbHelper.insertScan("Download Audit", result);
            sendWarningAlert(fileName, result);
        }
    }

    private void sendWarningAlert(String fileName, SecurityResult result) {
        NotificationManager manager = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (manager == null) return;

        Intent intent = new Intent(this, ThreatWarningActivity.class);
        intent.putExtra("extra_title", "⚠️ Suspicious Download");
        intent.putExtra("extra_scanned_text", fileName);
        intent.putExtra("extra_security_result", result);
        intent.setFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK);

        PendingIntent pi = PendingIntent.getActivity(
                this,
                NOTIFICATION_ID,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT | (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M ? PendingIntent.FLAG_IMMUTABLE : 0)
        );

        NotificationCompat.Builder builder = new NotificationCompat.Builder(this, CHANNEL_ID)
                .setSmallIcon(R.mipmap.ic_launcher)
                .setContentTitle("⚠️ Suspicious Download")
                .setContentText("File: " + fileName + " | Risk: " + result.getRiskScore() + "/100")
                .setStyle(new NotificationCompat.BigTextStyle()
                        .setBigContentTitle("⚠️ Suspicious Download")
                        .bigText("File: " + fileName + "\nRisk Score: " + result.getRiskScore() + "/100\nSeverity: " + result.getRiskLevel().name() + "\n" + result.getReason()))
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setCategory(NotificationCompat.CATEGORY_ALARM)
                .setAutoCancel(true)
                .setContentIntent(pi);

        manager.notify(NOTIFICATION_ID, builder.build());
        Log.d(TAG, "Dispatched suspicious download warning notification");
    }

    private void createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel channel = new NotificationChannel(
                    CHANNEL_ID,
                    "SafeShield Warnings",
                    NotificationManager.IMPORTANCE_HIGH
            );
            channel.setDescription("Critical security threats and phishing warning alerts");
            NotificationManager manager = getSystemService(NotificationManager.class);
            if (manager != null) {
                manager.createNotificationChannel(channel);
            }
        }
    }
}
