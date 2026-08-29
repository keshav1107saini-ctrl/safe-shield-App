package com.example.safeshield.ui;

import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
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
import androidx.appcompat.app.AppCompatDelegate;
import androidx.fragment.app.Fragment;

import com.example.safeshield.R;
import com.example.safeshield.db.ScanHistoryDbHelper;
import com.example.safeshield.security.PinDialogHelper;
import com.example.safeshield.security.PinManager;
import androidx.appcompat.widget.SwitchCompat;
import android.widget.SeekBar;
import com.example.safeshield.utils.ThresholdValidator;
import android.util.Log;

public class SettingsFragment extends Fragment {

    private static final String TAG = "SafeShield.Settings";

    private ScanHistoryDbHelper dbHelper;
    private SwitchCompat switchStrictMode;
    private Button btnThemeLight, btnThemeDark, btnThemeSystem;
    private Button btnClearHistory;
    private TextView tvVersion;

    private SharedPreferences prefs;
    private SharedPreferences pinPrefs;

    private Button btnPolicyStandard, btnPolicyStrict, btnPolicyCustom;
    private View layoutCustomPolicyOptions;
    private SwitchCompat switchCustomNotifications, switchCustomWeb, switchCustomDownloads;
    private SeekBar seekbarCustomThreshold;
    private TextView tvCustomThresholdValue;

    // Screen Content Protection Controls
    private TextView tvScreenStatusLabel;
    private Button btnScreenEnabled, btnScreenPause, btnScreenOff;
    private View layoutScreenPermissionWarning;
    private Button btnGrantScreenPermission;

    // Category Filter Controls
    private SwitchCompat switchFilterAdult, switchFilterGambling, switchFilterScam;
    private SwitchCompat switchFilterPhishing, switchFilterMalware, switchFilterDangerous;

    // Private DNS Controls
    private TextView tvDnsStatus;
    private Button btnConfigureDns;

    // Protection Lock Controls
    private TextView tvLockStatus;
    private Button btnEnableChangePIN;
    private Button btnForgotPin;

    @Nullable
    @Override
    public View onCreateView(@NonNull LayoutInflater inflater, @Nullable ViewGroup container, @Nullable Bundle savedInstanceState) {
        return inflater.inflate(R.layout.fragment_settings, container, false);
    }

    @Override
    public void onViewCreated(@NonNull View view, @Nullable Bundle savedInstanceState) {
        super.onViewCreated(view, savedInstanceState);

        dbHelper  = ScanHistoryDbHelper.getInstance(requireContext());
        prefs     = requireContext().getSharedPreferences("safeshield_settings", Context.MODE_PRIVATE);
        pinPrefs  = requireContext().getSharedPreferences(PinManager.PREFS_NAME, Context.MODE_PRIVATE);

        // ── Scan Configurations ──────────────────────────────────────────────────
        switchStrictMode = view.findViewById(R.id.switch_strict_mode);
        btnThemeLight    = view.findViewById(R.id.btn_theme_light);
        btnThemeDark     = view.findViewById(R.id.btn_theme_dark);
        btnThemeSystem   = view.findViewById(R.id.btn_theme_system);
        btnClearHistory  = view.findViewById(R.id.btn_settings_clear_history);
        tvVersion        = view.findViewById(R.id.tv_settings_version);

        btnPolicyStandard    = view.findViewById(R.id.btn_policy_standard);
        btnPolicyStrict      = view.findViewById(R.id.btn_policy_strict);
        btnPolicyCustom      = view.findViewById(R.id.btn_policy_custom);
        layoutCustomPolicyOptions = view.findViewById(R.id.layout_custom_policy_options);
        switchCustomNotifications = view.findViewById(R.id.switch_custom_notifications);
        switchCustomWeb      = view.findViewById(R.id.switch_custom_web);
        switchCustomDownloads = view.findViewById(R.id.switch_custom_downloads);

        boolean strictEnabled = prefs.getBoolean("strict_mode", false);
        switchStrictMode.setChecked(strictEnabled);
        switchStrictMode.setOnCheckedChangeListener((buttonView, isChecked) -> {
            requireLockIfEnabled(() -> {
                prefs.edit().putBoolean("strict_mode", isChecked).apply();
                if (isChecked) {
                    changePolicy("STRICT");
                } else {
                    String current = prefs.getString("security_policy", "STANDARD");
                    if ("STRICT".equalsIgnoreCase(current)) changePolicy("STANDARD");
                }
                Toast.makeText(getContext(),
                    isChecked ? "Strict Threat Mode Enabled" : "Strict Threat Mode Disabled",
                    Toast.LENGTH_SHORT).show();
            }, () -> {
                // Revert switch if lock cancelled
                switchStrictMode.setChecked(!isChecked);
            });
        });

        String currentPolicy = prefs.getString("security_policy", "STANDARD");
        updatePolicyUI(currentPolicy);

        btnPolicyStandard.setOnClickListener(v -> requireLockIfEnabled(() -> changePolicy("STANDARD"), null));
        btnPolicyStrict.setOnClickListener(v -> requireLockIfEnabled(() -> changePolicy("STRICT"), null));
        btnPolicyCustom.setOnClickListener(v -> requireLockIfEnabled(() -> changePolicy("CUSTOM"), null));

        switchCustomNotifications.setChecked(prefs.getBoolean("custom_scan_notifications", true));
        switchCustomWeb.setChecked(prefs.getBoolean("custom_scan_web", true));
        switchCustomDownloads.setChecked(prefs.getBoolean("custom_scan_downloads", true));

        switchCustomNotifications.setOnCheckedChangeListener((btn, isChecked) ->
            prefs.edit().putBoolean("custom_scan_notifications", isChecked).apply());
        switchCustomWeb.setOnCheckedChangeListener((btn, isChecked) ->
            prefs.edit().putBoolean("custom_scan_web", isChecked).apply());
        switchCustomDownloads.setOnCheckedChangeListener((btn, isChecked) ->
            prefs.edit().putBoolean("custom_scan_downloads", isChecked).apply());

        seekbarCustomThreshold = view.findViewById(R.id.seekbar_custom_threshold);
        tvCustomThresholdValue = view.findViewById(R.id.tv_custom_threshold_value);

        int savedThreshold = ThresholdValidator.validate(
            prefs.getInt("custom_risk_threshold", ThresholdValidator.DEFAULT_THRESHOLD));
        seekbarCustomThreshold.setProgress(savedThreshold);
        tvCustomThresholdValue.setText(savedThreshold + "%");

        seekbarCustomThreshold.setOnSeekBarChangeListener(new SeekBar.OnSeekBarChangeListener() {
            @Override public void onProgressChanged(SeekBar seekBar, int progress, boolean fromUser) {
                int v2 = ThresholdValidator.validate(progress);
                tvCustomThresholdValue.setText(v2 + "%");
                prefs.edit().putInt("custom_risk_threshold", v2).apply();
            }
            @Override public void onStartTrackingTouch(SeekBar seekBar) {}
            @Override public void onStopTrackingTouch(SeekBar seekBar) {}
        });

        int currentTheme = prefs.getInt("theme_mode", AppCompatDelegate.MODE_NIGHT_FOLLOW_SYSTEM);
        updateThemeButtons(currentTheme);
        btnThemeLight.setOnClickListener(v -> changeTheme(AppCompatDelegate.MODE_NIGHT_NO));
        btnThemeDark.setOnClickListener(v -> changeTheme(AppCompatDelegate.MODE_NIGHT_YES));
        btnThemeSystem.setOnClickListener(v -> changeTheme(AppCompatDelegate.MODE_NIGHT_FOLLOW_SYSTEM));

        btnClearHistory.setOnClickListener(v -> {
            dbHelper.clearHistory();
            Toast.makeText(getContext(), "Local threat database wiped successfully.", Toast.LENGTH_SHORT).show();
            if (getActivity() instanceof MainActivity) {
                ((MainActivity) getActivity()).resetMainScores();
            }
        });

        // ── Screen Content Protection ────────────────────────────────────────────
        tvScreenStatusLabel       = view.findViewById(R.id.tv_screen_protection_status_label);
        btnScreenEnabled          = view.findViewById(R.id.btn_screen_enabled);
        btnScreenPause            = view.findViewById(R.id.btn_screen_pause);
        btnScreenOff              = view.findViewById(R.id.btn_screen_off);
        layoutScreenPermissionWarning = view.findViewById(R.id.layout_screen_permission_warning);
        btnGrantScreenPermission  = view.findViewById(R.id.btn_grant_screen_permission);

        String savedScreenState = prefs.getString("screen_protection_state", "OFF");
        updateScreenButtons(savedScreenState);

        btnScreenEnabled.setOnClickListener(v -> requireLockIfEnabled(() -> {
            prefs.edit().putString("screen_protection_state", "ENABLED").apply();
            updateScreenButtons("ENABLED");
            Toast.makeText(getContext(), "Screen Content Protection state: ENABLED", Toast.LENGTH_SHORT).show();
            if (getContext() != null) {
                getContext().sendBroadcast(new Intent("com.example.safeshield.MONITOR_STATE_CHANGED"));
            }
        }, null));

        btnScreenPause.setOnClickListener(v -> requireLockIfEnabled(() -> {
            prefs.edit().putString("screen_protection_state", "PAUSE").apply();
            updateScreenButtons("PAUSE");
            Toast.makeText(getContext(), "Screen Content Protection state: PAUSE", Toast.LENGTH_SHORT).show();
            if (getContext() != null) {
                getContext().sendBroadcast(new Intent("com.example.safeshield.MONITOR_STATE_CHANGED"));
            }
        }, null));

        btnScreenOff.setOnClickListener(v -> requireLockIfEnabled(() -> {
            prefs.edit().putString("screen_protection_state", "OFF").apply();
            updateScreenButtons("OFF");
            Toast.makeText(getContext(), "Screen Content Protection state: OFF", Toast.LENGTH_SHORT).show();
            if (getContext() != null) {
                getContext().sendBroadcast(new Intent("com.example.safeshield.MONITOR_STATE_CHANGED"));
            }
        }, null));

        btnGrantScreenPermission.setOnClickListener(v -> {
            try {
                startActivity(new Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS));
            } catch (Exception e) {
                Toast.makeText(getContext(), "Unable to open Accessibility settings", Toast.LENGTH_SHORT).show();
            }
        });

        // ── Category Filters ─────────────────────────────────────────────────────
        switchFilterAdult     = view.findViewById(R.id.switch_filter_adult);
        switchFilterGambling  = view.findViewById(R.id.switch_filter_gambling);
        switchFilterScam      = view.findViewById(R.id.switch_filter_scam);
        switchFilterPhishing  = view.findViewById(R.id.switch_filter_phishing);
        switchFilterMalware   = view.findViewById(R.id.switch_filter_malware);
        switchFilterDangerous = view.findViewById(R.id.switch_filter_dangerous);

        switchFilterAdult.setChecked(prefs.getBoolean("pref_filter_adult", true));
        switchFilterGambling.setChecked(prefs.getBoolean("pref_filter_gambling", true));
        switchFilterScam.setChecked(prefs.getBoolean("pref_filter_scam", true));
        switchFilterPhishing.setChecked(prefs.getBoolean("pref_filter_phishing", true));
        switchFilterMalware.setChecked(prefs.getBoolean("pref_filter_malware", true));
        switchFilterDangerous.setChecked(prefs.getBoolean("pref_filter_dangerous", true));

        switchFilterAdult.setOnCheckedChangeListener((btn, v2) -> prefs.edit().putBoolean("pref_filter_adult", v2).apply());
        switchFilterGambling.setOnCheckedChangeListener((btn, v2) -> prefs.edit().putBoolean("pref_filter_gambling", v2).apply());
        switchFilterScam.setOnCheckedChangeListener((btn, v2) -> prefs.edit().putBoolean("pref_filter_scam", v2).apply());
        switchFilterPhishing.setOnCheckedChangeListener((btn, v2) -> prefs.edit().putBoolean("pref_filter_phishing", v2).apply());
        switchFilterMalware.setOnCheckedChangeListener((btn, v2) -> prefs.edit().putBoolean("pref_filter_malware", v2).apply());
        switchFilterDangerous.setOnCheckedChangeListener((btn, v2) -> prefs.edit().putBoolean("pref_filter_dangerous", v2).apply());

        // ── Internet Protection (Private DNS) ────────────────────────────────────
        tvDnsStatus    = view.findViewById(R.id.tv_dns_status);
        btnConfigureDns = view.findViewById(R.id.btn_configure_dns);

        btnConfigureDns.setOnClickListener(v -> openPrivateDnsSettings());

        // ── Protection Lock ──────────────────────────────────────────────────────
        tvLockStatus      = view.findViewById(R.id.tv_lock_status);
        btnEnableChangePIN = view.findViewById(R.id.btn_enable_change_pin);
        btnForgotPin      = view.findViewById(R.id.btn_forgot_pin);

        btnEnableChangePIN.setOnClickListener(v -> {
            if (PinManager.isLockEnabled(pinPrefs)) {
                // Already enabled — verify existing PIN first before changing
                PinDialogHelper.showPinVerify(requireContext(), pinPrefs, new PinDialogHelper.PinVerifyCallback() {
                    @Override public void onVerified() {
                        PinDialogHelper.showPinSetup(requireContext(), pinPrefs, new PinDialogHelper.PinSetupCallback() {
                            @Override public void onPinSet(boolean success) {
                                Toast.makeText(getContext(), "PIN updated successfully.", Toast.LENGTH_SHORT).show();
                                updateLockStatus();
                            }
                            @Override public void onCancelled() {}
                        });
                    }
                    @Override public void onCancelled() {}
                });
            } else {
                // First-time setup
                PinDialogHelper.showPinSetup(requireContext(), pinPrefs, new PinDialogHelper.PinSetupCallback() {
                    @Override public void onPinSet(boolean success) {
                        Toast.makeText(getContext(), "Protection Lock enabled.", Toast.LENGTH_SHORT).show();
                        updateLockStatus();
                    }
                    @Override public void onCancelled() {}
                });
            }
        });

        btnForgotPin.setOnClickListener(v ->
            PinDialogHelper.showForgotPin(requireContext(), pinPrefs, new PinDialogHelper.ResetCallback() {
                @Override public void onResetConfirmed() {
                    Toast.makeText(getContext(), "Protection Lock reset. New PIN saved.", Toast.LENGTH_SHORT).show();
                    updateLockStatus();
                }
                @Override public void onCancelled() {}
            })
        );
    }

    // ── Private DNS ──────────────────────────────────────────────────────────────

    /**
     * Opens Android's Private DNS settings page.
     * We do NOT silently change the setting — we only redirect the user.
     *
     * API 29+ has a dedicated panel intent. Older versions fall back to Wi-Fi/network settings.
     */
    private void openPrivateDnsSettings() {
        boolean opened = false;

        // API 29+ — try the direct Private DNS settings page
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            try {
                Intent intent = new Intent(Settings.ACTION_WIRELESS_SETTINGS);
                startActivity(intent);
                opened = true;
            } catch (Exception e) {
                Log.d(TAG, "ACTION_WIRELESS_SETTINGS not available: " + e.getMessage());
            }
        }

        if (!opened) {
            try {
                startActivity(new Intent(Settings.ACTION_SETTINGS));
            } catch (Exception e) {
                Toast.makeText(getContext(), "Cannot open Android Settings.", Toast.LENGTH_SHORT).show();
            }
        }
    }

    /**
     * Reads the actual Android Private DNS mode and updates the status label.
     * We only READ Settings.Global — we never write it.
     */
    private void refreshDnsStatus() {
        if (getContext() == null || tvDnsStatus == null) return;
        try {
            String dnsMode = Settings.Global.getString(
                requireContext().getContentResolver(), "private_dns_mode");

            if ("hostname".equals(dnsMode)) {
                String hostname = Settings.Global.getString(
                    requireContext().getContentResolver(), "private_dns_specifier");
                String label = (hostname != null && !hostname.isEmpty())
                    ? "Status: Enabled (" + hostname + ")"
                    : "Status: Enabled";
                tvDnsStatus.setText(label);
                tvDnsStatus.setTextColor(getResources().getColor(R.color.color_safe));
            } else if ("opportunistic".equals(dnsMode)) {
                tvDnsStatus.setText("Status: System Controlled");
                tvDnsStatus.setTextColor(getResources().getColor(R.color.color_medium));
            } else if ("off".equals(dnsMode)) {
                tvDnsStatus.setText("Status: Disabled");
                tvDnsStatus.setTextColor(getResources().getColor(R.color.text_secondary));
            } else {
                tvDnsStatus.setText("Status: System Controlled / Unknown");
                tvDnsStatus.setTextColor(getResources().getColor(R.color.text_secondary));
            }
        } catch (Exception e) {
            Log.e(TAG, "Could not read Private DNS mode: " + e.getMessage());
            tvDnsStatus.setText("Status: System Controlled / Unknown");
            tvDnsStatus.setTextColor(getResources().getColor(R.color.text_secondary));
        }
    }

    // ── Protection Lock ──────────────────────────────────────────────────────────

    private void updateLockStatus() {
        if (tvLockStatus == null || btnForgotPin == null) return;
        boolean lockEnabled = PinManager.isLockEnabled(pinPrefs);
        if (lockEnabled) {
            tvLockStatus.setText("Status: Enabled");
            tvLockStatus.setTextColor(getResources().getColor(R.color.color_safe));
            btnEnableChangePIN.setText("Change PIN");
            btnForgotPin.setVisibility(View.VISIBLE);
        } else {
            tvLockStatus.setText("Status: Disabled");
            tvLockStatus.setTextColor(getResources().getColor(R.color.text_secondary));
            btnEnableChangePIN.setText("Enable Protection Lock");
            btnForgotPin.setVisibility(View.GONE);
        }
    }

    /**
     * If Protection Lock is enabled, shows the PIN verify dialog before executing the action.
     * If lock is NOT enabled, executes the action directly.
     *
     * @param onUnlocked  Runnable executed when lock is verified (or if lock is off).
     * @param onCancelled Runnable executed if the user cancels the PIN dialog (may be null).
     */
    private void requireLockIfEnabled(Runnable onUnlocked, Runnable onCancelled) {
        if (PinManager.isLockEnabled(pinPrefs)) {
            PinDialogHelper.showPinVerify(requireContext(), pinPrefs, new PinDialogHelper.PinVerifyCallback() {
                @Override public void onVerified() {
                    if (onUnlocked != null) onUnlocked.run();
                }
                @Override public void onCancelled() {
                    if (onCancelled != null) onCancelled.run();
                }
            });
        } else {
            if (onUnlocked != null) onUnlocked.run();
        }
    }

    // ── Policy / Theme helpers ────────────────────────────────────────────────────

    private void changePolicy(String policy) {
        prefs.edit().putString("security_policy", policy).apply();
        boolean isStrict = "STRICT".equalsIgnoreCase(policy);
        prefs.edit().putBoolean("strict_mode", isStrict).apply();
        if (switchStrictMode != null && switchStrictMode.isChecked() != isStrict) {
            switchStrictMode.setChecked(isStrict);
        }
        updatePolicyUI(policy);
        Toast.makeText(getContext(), "Security policy updated to: " + policy, Toast.LENGTH_SHORT).show();
    }

    private void updatePolicyUI(String policy) {
        if (getContext() == null) return;
        btnPolicyStandard.setBackgroundTintList(getResources().getColorStateList(R.color.background));
        btnPolicyStandard.setTextColor(getResources().getColor(R.color.text_secondary));
        btnPolicyStrict.setBackgroundTintList(getResources().getColorStateList(R.color.background));
        btnPolicyStrict.setTextColor(getResources().getColor(R.color.text_secondary));
        btnPolicyCustom.setBackgroundTintList(getResources().getColorStateList(R.color.background));
        btnPolicyCustom.setTextColor(getResources().getColor(R.color.text_secondary));

        if ("STANDARD".equalsIgnoreCase(policy)) {
            btnPolicyStandard.setBackgroundTintList(getResources().getColorStateList(R.color.primary));
            btnPolicyStandard.setTextColor(getResources().getColor(R.color.text_primary));
            layoutCustomPolicyOptions.setVisibility(View.GONE);
        } else if ("STRICT".equalsIgnoreCase(policy)) {
            btnPolicyStrict.setBackgroundTintList(getResources().getColorStateList(R.color.primary));
            btnPolicyStrict.setTextColor(getResources().getColor(R.color.text_primary));
            layoutCustomPolicyOptions.setVisibility(View.GONE);
        } else {
            btnPolicyCustom.setBackgroundTintList(getResources().getColorStateList(R.color.primary));
            btnPolicyCustom.setTextColor(getResources().getColor(R.color.text_primary));
            layoutCustomPolicyOptions.setVisibility(View.VISIBLE);
        }
    }

    private void changeTheme(int mode) {
        prefs.edit().putInt("theme_mode", mode).apply();
        updateThemeButtons(mode);
        AppCompatDelegate.setDefaultNightMode(mode);
        Toast.makeText(getContext(), "Theme settings updated.", Toast.LENGTH_SHORT).show();
    }

    private void updateThemeButtons(int activeMode) {
        btnThemeLight.setBackgroundTintList(getResources().getColorStateList(R.color.background));
        btnThemeLight.setTextColor(getResources().getColor(R.color.text_secondary));
        btnThemeDark.setBackgroundTintList(getResources().getColorStateList(R.color.background));
        btnThemeDark.setTextColor(getResources().getColor(R.color.text_secondary));
        btnThemeSystem.setBackgroundTintList(getResources().getColorStateList(R.color.background));
        btnThemeSystem.setTextColor(getResources().getColor(R.color.text_secondary));

        if (activeMode == AppCompatDelegate.MODE_NIGHT_NO) {
            btnThemeLight.setBackgroundTintList(getResources().getColorStateList(R.color.primary));
            btnThemeLight.setTextColor(getResources().getColor(R.color.text_primary));
        } else if (activeMode == AppCompatDelegate.MODE_NIGHT_YES) {
            btnThemeDark.setBackgroundTintList(getResources().getColorStateList(R.color.primary));
            btnThemeDark.setTextColor(getResources().getColor(R.color.text_primary));
        } else {
            btnThemeSystem.setBackgroundTintList(getResources().getColorStateList(R.color.primary));
            btnThemeSystem.setTextColor(getResources().getColor(R.color.text_primary));
        }
    }

    // ── Screen Content Protection ─────────────────────────────────────────────────

    private final android.content.BroadcastReceiver stateReceiver = new android.content.BroadcastReceiver() {
        @Override
        public void onReceive(android.content.Context context, Intent intent) {
            if (prefs != null) {
                updateScreenButtons(prefs.getString("screen_protection_state", "OFF"));
            }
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
            try { getContext().unregisterReceiver(stateReceiver); } catch (Exception ignored) {}
        }
    }

    @Override
    public void onResume() {
        super.onResume();
        if (prefs != null) {
            updateScreenButtons(prefs.getString("screen_protection_state", "OFF"));
        }
        refreshDnsStatus();
        updateLockStatus();
    }

    private void updateScreenButtons(String state) {
        if (getContext() == null) return;

        btnScreenEnabled.setBackgroundTintList(getResources().getColorStateList(R.color.background));
        btnScreenEnabled.setTextColor(getResources().getColor(R.color.text_secondary));
        btnScreenPause.setBackgroundTintList(getResources().getColorStateList(R.color.background));
        btnScreenPause.setTextColor(getResources().getColor(R.color.text_secondary));
        btnScreenOff.setBackgroundTintList(getResources().getColorStateList(R.color.background));
        btnScreenOff.setTextColor(getResources().getColor(R.color.text_secondary));

        boolean serviceConnected = com.example.safeshield.service.ScreenContentProtectionService.isServiceConnected();
        boolean permissionGranted = com.example.safeshield.service.ScreenContentProtectionService.isAccessibilityPermissionGranted(getContext());

        if ("ENABLED".equalsIgnoreCase(state)) {
            btnScreenEnabled.setBackgroundTintList(getResources().getColorStateList(R.color.primary));
            btnScreenEnabled.setTextColor(getResources().getColor(R.color.text_primary));
            if (serviceConnected) {
                tvScreenStatusLabel.setText("Status: Enabled");
                layoutScreenPermissionWarning.setVisibility(View.GONE);
            } else if (!permissionGranted) {
                tvScreenStatusLabel.setText("Status: Enabled — Permission required");
                layoutScreenPermissionWarning.setVisibility(View.VISIBLE);
            } else {
                tvScreenStatusLabel.setText("Status: Service unavailable");
                layoutScreenPermissionWarning.setVisibility(View.VISIBLE);
            }
        } else if ("PAUSE".equalsIgnoreCase(state)) {
            btnScreenPause.setBackgroundTintList(getResources().getColorStateList(R.color.primary));
            btnScreenPause.setTextColor(getResources().getColor(R.color.text_primary));
            tvScreenStatusLabel.setText("Status: Pause");
            layoutScreenPermissionWarning.setVisibility(View.GONE);
        } else {
            btnScreenOff.setBackgroundTintList(getResources().getColorStateList(R.color.primary));
            btnScreenOff.setTextColor(getResources().getColor(R.color.text_primary));
            tvScreenStatusLabel.setText("Status: Off");
            layoutScreenPermissionWarning.setVisibility(View.GONE);
        }
    }
}
