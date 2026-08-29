package com.example.safeshield.ui;

import android.app.Notification;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.service.notification.StatusBarNotification;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.ProgressBar;
import android.widget.TextView;
import android.widget.Toast;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.fragment.app.Fragment;

import com.example.safeshield.R;
import com.example.safeshield.db.ScanHistoryDbHelper;
import com.example.safeshield.detector.AdvancedRiskEngine;
import com.example.safeshield.model.RiskLevel;
import com.example.safeshield.model.SecurityResult;
import com.example.safeshield.service.NotificationScannerService;

public class ScanFragment extends Fragment {

    private View layoutScanLock;
    private View layoutScanDashboard;
    private Button btnEnableAccess;
    private Button btnStartScan;
    private ProgressBar pbScanLoading;
    private View layoutCleanState;
    private TextView tvCleanSummary;

    private AdvancedRiskEngine riskEngine;
    private ScanHistoryDbHelper dbHelper;

    @Nullable
    @Override
    public View onCreateView(@NonNull LayoutInflater inflater, @Nullable ViewGroup container, @Nullable Bundle savedInstanceState) {
        return inflater.inflate(R.layout.fragment_scan, container, false);
    }

    @Override
    public void onViewCreated(@NonNull View view, @Nullable Bundle savedInstanceState) {
        super.onViewCreated(view, savedInstanceState);

        riskEngine = new AdvancedRiskEngine(requireContext());
        dbHelper = ScanHistoryDbHelper.getInstance(requireContext());

        // Bind Views
        layoutScanLock = view.findViewById(R.id.layout_scan_lock);
        layoutScanDashboard = view.findViewById(R.id.layout_scan_dashboard);
        btnEnableAccess = view.findViewById(R.id.btn_enable_notification_access);
        btnStartScan = view.findViewById(R.id.btn_start_scan);
        pbScanLoading = view.findViewById(R.id.pb_scan_loading);
        layoutCleanState = view.findViewById(R.id.layout_scan_clean_state);
        tvCleanSummary = view.findViewById(R.id.tv_scan_clean_summary);

        // Click listeners
        btnEnableAccess.setOnClickListener(v -> {
            try {
                Intent intent = new Intent("android.settings.ACTION_NOTIFICATION_LISTENER_SETTINGS");
                startActivity(intent);
            } catch (Exception e) {
                Toast.makeText(getContext(), "Unable to open notification settings", Toast.LENGTH_SHORT).show();
            }
        });

        btnStartScan.setOnClickListener(v -> runAutomaticScan());
    }

    @Override
    public void onResume() {
        super.onResume();
        checkPermissionsAndToggleUI();
    }

    private void checkPermissionsAndToggleUI() {
        if (getContext() == null) return;

        boolean isAccessGranted = NotificationScannerService.isNotificationAccessGranted(requireContext());
        if (isAccessGranted) {
            layoutScanDashboard.setVisibility(View.VISIBLE);
            layoutScanLock.setVisibility(View.GONE);
        } else {
            layoutScanLock.setVisibility(View.VISIBLE);
            layoutScanDashboard.setVisibility(View.GONE);
        }
    }

    private void runAutomaticScan() {
        // Show loading and disable scan button
        pbScanLoading.setVisibility(View.VISIBLE);
        layoutCleanState.setVisibility(View.GONE);
        btnStartScan.setEnabled(false);

        // Run simulation loader for 1.5 seconds to build a premium feel
        new Handler(Looper.getMainLooper()).postDelayed(() -> {
            if (!isAdded() || getContext() == null) return;

            if (!NotificationScannerService.isServiceConnected()) {
                Toast.makeText(getContext(), "Notification monitor is not active. Enable Notification Access first.", Toast.LENGTH_LONG).show();
                pbScanLoading.setVisibility(View.GONE);
                btnStartScan.setEnabled(true);
                return;
            }
            NotificationScannerService serviceInstance = NotificationScannerService.getInstance();

            // Retrieve active notifications from notification drawer listener
            StatusBarNotification[] sbns = serviceInstance.getActiveNotifications();
            int analyzedCount = 0;
            SecurityResult highestRiskResult = null;
            String highestRiskText = null;
            String highestRiskPkg = null;

            if (sbns != null) {
                for (StatusBarNotification sbn : sbns) {
                    String pkg = sbn.getPackageName();
                    // Skip self-notifications
                    if (pkg == null || pkg.equals(getContext().getPackageName())) {
                        continue;
                    }
                    if (sbn.getNotification() == null || sbn.getNotification().extras == null) {
                        continue;
                    }

                    CharSequence textChar = sbn.getNotification().extras.getCharSequence(Notification.EXTRA_TEXT);
                    if (textChar == null) {
                        continue;
                    }
                    String text = textChar.toString().trim();
                    if (text.isEmpty()) {
                        continue;
                    }

                    analyzedCount++;
                    SecurityResult result = riskEngine.analyze(text, "Notification Audit (" + pkg + ")");

                    // Track notification with the highest risk score
                    if (highestRiskResult == null || result.getRiskScore() > highestRiskResult.getRiskScore()) {
                        highestRiskResult = result;
                        highestRiskText = text;
                        highestRiskPkg = pkg;
                    }
                }
            }

            // Hide loading states
            pbScanLoading.setVisibility(View.GONE);
            btnStartScan.setEnabled(true);

            // Display results
            if (highestRiskResult == null || highestRiskResult.getRiskScore() < 25) {
                // Safe / Clean State
                layoutCleanState.setVisibility(View.VISIBLE);
                tvCleanSummary.setText("Analyzed " + analyzedCount + " active notification(s).");
            } else {
                // Threat Detected State - Save to SQLite history
                dbHelper.insertScan("Notification Audit", highestRiskResult);

                // Open detailed analysis screen passing the threat details
                if (getActivity() instanceof MainActivity) {
                    // Transition to ScanResultFragment passing package details
                    ScanResultFragment resultFragment = ScanResultFragment.newInstance(highestRiskResult, highestRiskText, highestRiskPkg);
                    ((MainActivity) getActivity()).showScanResult(resultFragment);
                }
            }
        }, 1500);
    }
}
