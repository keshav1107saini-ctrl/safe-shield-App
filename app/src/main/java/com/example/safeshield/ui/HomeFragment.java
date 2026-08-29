package com.example.safeshield.ui;

import android.Manifest;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Bundle;
import android.provider.Settings;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.TextView;
import android.widget.Toast;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.core.content.ContextCompat;
import androidx.fragment.app.Fragment;

import com.example.safeshield.R;
import com.example.safeshield.db.ScanHistoryDbHelper;
import com.example.safeshield.model.RiskLevel;
import com.example.safeshield.model.SecurityResult;
import com.example.safeshield.service.NotificationScannerService;
import androidx.appcompat.widget.SwitchCompat;
import android.widget.LinearLayout;
import com.example.safeshield.service.DownloadMonitorService;
import com.example.safeshield.service.ScreenContentProtectionService;
import android.service.notification.NotificationListenerService;
import android.util.Log;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.List;
import java.util.Locale;

public class HomeFragment extends Fragment {

    private com.example.safeshield.security.SecurityManager securityManager;
    private ScanHistoryDbHelper dbHelper;

    private TextView tvSecurityScore;
    private TextView tvScoreStatusText;
    private TextView tvScoreStatusDesc;

    private TextView tvShieldStatus;
    private SwitchCompat switchProtection;

    private TextView tvStatsThreats;
    private TextView tvStatsScans;

    private Button btnQuickScan;

    // Permission Banner Views
    private View cardPermissionWarning;
    private Button btnGrantPermission;

    // Real-Time Channels Monitor Views
    private TextView tvStatusMessage;
    private TextView tvStatusWeb;
    private TextView tvStatusDownloads;
    private TextView tvStatusScreen;

    // Recent Security Events Views
    private TextView tvEventsEmpty;
    private LinearLayout layoutEventsContainer;

    @Nullable
    @Override
    public View onCreateView(@NonNull LayoutInflater inflater, @Nullable ViewGroup container, @Nullable Bundle savedInstanceState) {
        return inflater.inflate(R.layout.fragment_home, container, false);
    }

    @Override
    public void onViewCreated(@NonNull View view, @Nullable Bundle savedInstanceState) {
        super.onViewCreated(view, savedInstanceState);

        securityManager = com.example.safeshield.security.SecurityManager.getInstance();
        dbHelper = ScanHistoryDbHelper.getInstance(requireContext());

        // Bind Views
        tvSecurityScore = view.findViewById(R.id.tv_security_score);
        tvScoreStatusText = view.findViewById(R.id.tv_score_status_text);
        tvScoreStatusDesc = view.findViewById(R.id.tv_score_status_desc);

        tvShieldStatus = view.findViewById(R.id.tv_shield_status);
        switchProtection = view.findViewById(R.id.switch_protection);

        tvStatsThreats = view.findViewById(R.id.tv_stats_threats);
        tvStatsScans = view.findViewById(R.id.tv_stats_scans);

        btnQuickScan = view.findViewById(R.id.btn_quick_scan);

        // Bind Permission Warning Banner
        cardPermissionWarning = view.findViewById(R.id.card_notification_permission_warning);
        btnGrantPermission = view.findViewById(R.id.btn_grant_notification_access);

        btnGrantPermission.setOnClickListener(v -> {
            try {
                Intent intent = new Intent("android.settings.ACTION_NOTIFICATION_LISTENER_SETTINGS");
                startActivity(intent);
            } catch (Exception e) {
                Toast.makeText(getContext(), "Unable to open notification settings", Toast.LENGTH_SHORT).show();
            }
        });

        // Bind Real-Time Monitor Views
        tvStatusMessage = view.findViewById(R.id.tv_status_message_protection);
        tvStatusWeb = view.findViewById(R.id.tv_status_web_protection);
        tvStatusDownloads = view.findViewById(R.id.tv_status_downloads_protection);
        tvStatusScreen = view.findViewById(R.id.tv_status_screen_protection);

        // Bind Recent Security Events Views
        tvEventsEmpty = view.findViewById(R.id.tv_events_empty);
        layoutEventsContainer = view.findViewById(R.id.layout_events_container);

        // Read the persisted protection state from SharedPreferences.
        // SecurityManager.protectionActive defaults to 'true' in-memory. Reading from
        // prefs gives us the last user-chosen state so we never auto-start services.
        SharedPreferences prefs = getSharedPreferences();
        boolean storedActive = prefs.getBoolean("protection_active", false);
        if (securityManager.isProtectionActive() != storedActive) {
            securityManager.setProtectionActive(storedActive);
        }

        // Initialise the toggle from the persisted state
        switchProtection.setChecked(storedActive);
        switchProtection.setOnCheckedChangeListener((buttonView, isChecked) -> {
            securityManager.setProtectionActive(isChecked);

            if (getContext() != null) {
                prefs.edit().putBoolean("protection_active", isChecked).apply();

                if (isChecked) {
                    // Start background monitors (no VPN)
                    getContext().startService(new Intent(getContext(), DownloadMonitorService.class));
                } else {
                    // Pause background monitors
                    getContext().stopService(new Intent(getContext(), DownloadMonitorService.class));
                }
            }

            updateDashboard();
            Toast.makeText(getContext(),
                isChecked ? "Protection Shield Enabled" : "Protection Shield Paused",
                Toast.LENGTH_SHORT).show();
        });

        // Quick Scan click transitions to Scan tab
        btnQuickScan.setOnClickListener(v -> {
            if (getActivity() instanceof MainActivity) {
                ((MainActivity) getActivity()).switchToTab(R.id.nav_scan);
            }
        });

        // Request POST_NOTIFICATIONS runtime permission on Android 13+
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(requireContext(), Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 101);
            }
        }

        updateDashboard();
    }

    private final android.content.BroadcastReceiver stateReceiver = new android.content.BroadcastReceiver() {
        @Override
        public void onReceive(android.content.Context context, Intent intent) {
            Log.d("SafeShield", "Received MONITOR_STATE_CHANGED broadcast");
            updateDashboard();
        }
    };

    @Override
    public void onStart() {
        super.onStart();
        if (getContext() != null) {
            getContext().registerReceiver(stateReceiver,
                new android.content.IntentFilter("com.example.safeshield.MONITOR_STATE_CHANGED"));
        }
    }

    @Override
    public void onStop() {
        super.onStop();
        if (getContext() != null) {
            try {
                getContext().unregisterReceiver(stateReceiver);
            } catch (Exception e) {
                // ignore — receiver may not have been registered if context was null on start
            }
        }
    }

    @Override
    public void onResume() {
        super.onResume();

        // Reconnect/rebind the notification monitor if permission is granted but not connected
        boolean isAccessGranted = NotificationScannerService.isNotificationAccessGranted(requireContext());
        if (isAccessGranted && !NotificationScannerService.isServiceConnected()) {
            NotificationScannerService.toggleNotificationListenerService(requireContext());
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                try {
                    android.content.ComponentName cn = new android.content.ComponentName(
                        requireContext(), NotificationScannerService.class);
                    NotificationListenerService.requestRebind(cn);
                } catch (Exception e) {
                    Log.e("SafeShield", "Error requesting notification service rebind: " + e.getMessage());
                }
            }
        }

        updateDashboard();
    }

    private void updateDashboard() {
        boolean isShieldActive = securityManager.isProtectionActive();

        // 1. Update Shield Status
        if (isShieldActive) {
            tvShieldStatus.setText("Shield: ACTIVE");
            tvShieldStatus.setTextColor(getResources().getColor(R.color.color_safe));
            if (!switchProtection.isChecked()) switchProtection.setChecked(true);
        } else {
            tvShieldStatus.setText("Shield: PAUSED");
            tvShieldStatus.setTextColor(getResources().getColor(R.color.text_secondary));
            if (switchProtection.isChecked()) switchProtection.setChecked(false);
        }

        // 2. Fetch history records
        List<ScanHistoryDbHelper.HistoricalScan> history = dbHelper.getAllScans();
        int totalScans = history.size();

        int threatsCount = 0;
        int maxDeduct = 0;

        for (ScanHistoryDbHelper.HistoricalScan item : history) {
            RiskLevel lvl = item.getResult().getRiskLevel();
            if (lvl != RiskLevel.SAFE && lvl != RiskLevel.LOW) {
                threatsCount++;
                if (lvl == RiskLevel.CRITICAL) {
                    maxDeduct += 25;
                } else if (lvl == RiskLevel.HIGH || lvl == RiskLevel.DANGEROUS) {
                    maxDeduct += 15;
                } else if (lvl == RiskLevel.MEDIUM || lvl == RiskLevel.SUSPICIOUS) {
                    maxDeduct += 10;
                }
            }
        }

        // 3. Compute overall score
        int finalScore;
        if (!isShieldActive) {
            finalScore = 50;
        } else {
            finalScore = Math.max(0, 100 - maxDeduct);
        }

        tvSecurityScore.setText(String.valueOf(finalScore));
        tvStatsScans.setText(String.valueOf(totalScans));
        tvStatsThreats.setText(String.valueOf(threatsCount));

        // 4. Update status labels
        if (finalScore == 100) {
            tvScoreStatusText.setText("SYSTEM SECURE");
            tvScoreStatusText.setTextColor(getResources().getColor(R.color.color_safe));
            tvScoreStatusDesc.setText("All security shields active. No indicators found.");
        } else if (finalScore >= 75) {
            tvScoreStatusText.setText("SYSTEM SECURE (WARNINGS)");
            tvScoreStatusText.setTextColor(getResources().getColor(R.color.color_medium));
            tvScoreStatusDesc.setText("Some suspicious items logged in history. Check details.");
        } else if (finalScore >= 50) {
            tvScoreStatusText.setText("ATTENTION REQUIRED");
            tvScoreStatusText.setTextColor(getResources().getColor(R.color.color_high));
            tvScoreStatusDesc.setText(isShieldActive
                ? "Multiple high risk items found in history database."
                : "Your threat shield is disabled! Security score is reduced.");
        } else {
            tvScoreStatusText.setText("CRITICAL RISK");
            tvScoreStatusText.setTextColor(getResources().getColor(R.color.color_critical));
            tvScoreStatusDesc.setText("Immediate clean required! Severe security hazards present.");
        }

        // 5. Update Real-Time Protection Monitor rows
        if (getContext() != null) {
            if (!isShieldActive) {
                tvStatusMessage.setText("PAUSED");
                tvStatusMessage.setTextColor(getResources().getColor(R.color.text_secondary));
                tvStatusWeb.setText("PAUSED");
                tvStatusWeb.setTextColor(getResources().getColor(R.color.text_secondary));
                tvStatusDownloads.setText("PAUSED");
                tvStatusDownloads.setTextColor(getResources().getColor(R.color.text_secondary));
                tvStatusScreen.setText("PAUSED");
                tvStatusScreen.setTextColor(getResources().getColor(R.color.text_secondary));
            } else {
                // Notification / Message Monitor
                boolean isAccessGranted = NotificationScannerService.isNotificationAccessGranted(requireContext());
                if (!isAccessGranted) {
                    tvStatusMessage.setText("PERMISSION REQUIRED");
                    tvStatusMessage.setTextColor(getResources().getColor(R.color.color_critical));
                } else if (NotificationScannerService.isServiceConnected()) {
                    tvStatusMessage.setText("ACTIVE");
                    tvStatusMessage.setTextColor(getResources().getColor(R.color.color_safe));
                } else if (NotificationScannerService.isServiceDisconnected()) {
                    tvStatusMessage.setText("DISCONNECTED");
                    tvStatusMessage.setTextColor(getResources().getColor(R.color.color_medium));
                } else {
                    tvStatusMessage.setText("CONNECTING...");
                    tvStatusMessage.setTextColor(getResources().getColor(R.color.color_medium));
                }

                // Web / Link Protection — shows Private DNS state (read-only, no VPN)
                updatePrivateDnsStatusRow();

                // Downloads monitor
                if (DownloadMonitorService.isRunning()) {
                    tvStatusDownloads.setText("ACTIVE");
                    tvStatusDownloads.setTextColor(getResources().getColor(R.color.color_safe));
                } else {
                    tvStatusDownloads.setText("DISABLED");
                    tvStatusDownloads.setTextColor(getResources().getColor(R.color.text_secondary));
                }

                // Screen Content Protection
                SharedPreferences screenPrefs = getSharedPreferences();
                String screenState = screenPrefs.getString("screen_protection_state", "OFF");
                boolean screenServiceRunning = ScreenContentProtectionService.isRunning();

                if ("ENABLED".equalsIgnoreCase(screenState) && screenServiceRunning) {
                    tvStatusScreen.setText("Enabled");
                    tvStatusScreen.setTextColor(getResources().getColor(R.color.color_safe));
                } else if ("PAUSE".equalsIgnoreCase(screenState)) {
                    tvStatusScreen.setText("Pause");
                    tvStatusScreen.setTextColor(getResources().getColor(R.color.color_medium));
                } else {
                    tvStatusScreen.setText("Off");
                    tvStatusScreen.setTextColor(getResources().getColor(R.color.text_secondary));
                }
            }
        }

        // 6. Update Recent Security Events
        layoutEventsContainer.removeAllViews();
        if (totalScans == 0) {
            tvEventsEmpty.setVisibility(View.VISIBLE);
        } else {
            tvEventsEmpty.setVisibility(View.GONE);
            LayoutInflater inflater = LayoutInflater.from(getContext());
            int limit = Math.min(3, totalScans);
            SimpleDateFormat sdf = new SimpleDateFormat("hh:mm a", Locale.getDefault());

            for (int i = 0; i < limit; i++) {
                ScanHistoryDbHelper.HistoricalScan scan = history.get(i);
                SecurityResult res = scan.getResult();

                View eventView = inflater.inflate(R.layout.item_security_event, layoutEventsContainer, false);
                TextView tvType   = eventView.findViewById(R.id.tv_event_type);
                TextView tvLevel  = eventView.findViewById(R.id.tv_event_level);
                TextView tvMeta   = eventView.findViewById(R.id.tv_event_meta);
                TextView tvReason = eventView.findViewById(R.id.tv_event_reason);
                TextView tvAction = eventView.findViewById(R.id.tv_event_action);

                tvType.setText(scan.getScanType().toUpperCase());

                RiskLevel lvl = res.getRiskLevel();
                tvLevel.setText(lvl.name());

                int levelColorRes = R.color.text_secondary;
                if (lvl == RiskLevel.SAFE || lvl == RiskLevel.LOW) {
                    levelColorRes = R.color.color_low;
                } else if (lvl == RiskLevel.MEDIUM || lvl == RiskLevel.SUSPICIOUS) {
                    levelColorRes = R.color.color_medium;
                } else if (lvl == RiskLevel.DANGEROUS || lvl == RiskLevel.HIGH) {
                    levelColorRes = R.color.color_high;
                } else if (lvl == RiskLevel.CRITICAL) {
                    levelColorRes = R.color.color_critical;
                }
                tvLevel.setTextColor(getResources().getColor(levelColorRes));

                String timeStr = sdf.format(new Date(res.getTimestamp()));
                tvMeta.setText(timeStr + " | Source: " + res.getSourceModule() + " | Risk Score: " + res.getRiskScore() + "/100");
                tvReason.setText("Reason: " + res.getReason());
                tvAction.setText("Action: " + res.getRecommendation());

                layoutEventsContainer.addView(eventView);
            }
        }

        // 7. Notification permission banner
        if (getContext() != null) {
            if (NotificationScannerService.isNotificationAccessGranted(requireContext())) {
                cardPermissionWarning.setVisibility(View.GONE);
            } else {
                cardPermissionWarning.setVisibility(View.VISIBLE);
            }
        }
    }

    /**
     * Reads the actual Android Private DNS mode from Settings.Global and updates
     * the Web / Link Protection status row accordingly.
     *
     * We ONLY READ — we never write to Settings.Global (requires system permission).
     * The user configures DNS in Android Settings; we just reflect the current state.
     *
     * Possible values of "private_dns_mode":
     *   "off"          → DNS-over-TLS disabled
     *   "opportunistic"→ OS uses DoT opportunistically (no specific hostname)
     *   "hostname"     → User has set a specific Private DNS hostname
     *   null / other   → Unknown / system controlled
     */
    private void updatePrivateDnsStatusRow() {
        if (getContext() == null) return;
        try {
            String dnsMode = Settings.Global.getString(
                requireContext().getContentResolver(), "private_dns_mode");

            if ("hostname".equals(dnsMode)) {
                tvStatusWeb.setText("CONFIGURED");
                tvStatusWeb.setTextColor(getResources().getColor(R.color.color_safe));
            } else if ("opportunistic".equals(dnsMode)) {
                tvStatusWeb.setText("SYSTEM CONTROLLED");
                tvStatusWeb.setTextColor(getResources().getColor(R.color.color_medium));
            } else if ("off".equals(dnsMode)) {
                tvStatusWeb.setText("DNS: OFF");
                tvStatusWeb.setTextColor(getResources().getColor(R.color.text_secondary));
            } else {
                // null, empty, or unknown — don't claim active status
                tvStatusWeb.setText("UNKNOWN");
                tvStatusWeb.setTextColor(getResources().getColor(R.color.text_secondary));
            }
        } catch (Exception e) {
            Log.e("SafeShield", "Could not read Private DNS mode: " + e.getMessage());
            tvStatusWeb.setText("SYSTEM CONTROLLED");
            tvStatusWeb.setTextColor(getResources().getColor(R.color.text_secondary));
        }
    }

    /** Returns the shared preferences instance used for all SafeShield settings. */
    private SharedPreferences getSharedPreferences() {
        return requireContext().getSharedPreferences(
            "safeshield_settings", android.content.Context.MODE_PRIVATE);
    }
}
