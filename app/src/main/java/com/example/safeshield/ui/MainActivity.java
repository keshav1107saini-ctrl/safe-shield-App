package com.example.safeshield.ui;

import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.TextView;

import androidx.appcompat.app.AppCompatActivity;
import androidx.fragment.app.Fragment;
import androidx.fragment.app.FragmentTransaction;

import com.example.safeshield.R;
import com.example.safeshield.model.SecurityResult;
import com.example.safeshield.security.AppPasswordManager;
import com.google.android.material.bottomnavigation.BottomNavigationView;

public class MainActivity extends AppCompatActivity {

    private BottomNavigationView bottomNavigation;
    private View navDivider;
    private View fragmentContainer;

    // Authentication Views
    private View layoutAuthContainer;
    private TextView tvAuthTitle;
    private TextView tvAuthDesc;
    private EditText etAuthPassword;
    private EditText etAuthConfirmPassword;
    private TextView tvAuthError;
    private Button btnAuthAction;

    private SharedPreferences authPrefs;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        authPrefs = getSharedPreferences(AppPasswordManager.PREFS_NAME, Context.MODE_PRIVATE);

        // Bind main navigation views
        bottomNavigation = findViewById(R.id.bottom_navigation);
        navDivider = findViewById(R.id.nav_divider);
        fragmentContainer = findViewById(R.id.fragment_container);

        // Bind authentication overlay views
        layoutAuthContainer = findViewById(R.id.layout_auth_container);
        tvAuthTitle = findViewById(R.id.tv_auth_title);
        tvAuthDesc = findViewById(R.id.tv_auth_desc);
        etAuthPassword = findViewById(R.id.et_auth_password);
        etAuthConfirmPassword = findViewById(R.id.et_auth_confirm_password);
        tvAuthError = findViewById(R.id.tv_auth_error);
        btnAuthAction = findViewById(R.id.btn_auth_action);

        bottomNavigation.setOnItemSelectedListener(item -> {
            int itemId = item.getItemId();
            Fragment fragment = null;

            if (itemId == R.id.nav_home) {
                fragment = new HomeFragment();
            } else if (itemId == R.id.nav_scan) {
                fragment = new ScanFragment();
            } else if (itemId == R.id.nav_history) {
                fragment = new HistoryFragment();
            } else if (itemId == R.id.nav_settings) {
                fragment = new SettingsFragment();
            }

            if (fragment != null) {
                loadFragment(fragment, false);
                return true;
            }
            return false;
        });

        // Check authentication state
        if (!AppPasswordManager.isUnlocked()) {
            showAuthScreen();
        } else {
            unlockAndShowApp();
            if (savedInstanceState == null) {
                loadFragment(new HomeFragment(), false);
            }
            handleIntent(getIntent());
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (!AppPasswordManager.isUnlocked()) {
            showAuthScreen();
        }
    }

    private void showAuthScreen() {
        getWindow().setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        );

        fragmentContainer.setVisibility(View.GONE);
        navDivider.setVisibility(View.GONE);
        bottomNavigation.setVisibility(View.GONE);
        layoutAuthContainer.setVisibility(View.VISIBLE);

        tvAuthError.setVisibility(View.GONE);
        clearInputFields();

        boolean hasPassword = AppPasswordManager.hasPassword(authPrefs);

        if (!hasPassword) {
            // First Launch Flow: Create SafeShield Password
            tvAuthTitle.setText("Create SafeShield Password");
            tvAuthDesc.setText("Set a password to secure access to SafeShield.");
            etAuthPassword.setHint("Create Password");
            etAuthConfirmPassword.setVisibility(View.VISIBLE);
            btnAuthAction.setText("Set Password");

            btnAuthAction.setOnClickListener(v -> {
                String pwd = etAuthPassword.getText().toString();
                String confirm = etAuthConfirmPassword.getText().toString();

                if (pwd.trim().isEmpty() || confirm.trim().isEmpty()) {
                    tvAuthError.setText("Password fields cannot be empty.");
                    tvAuthError.setVisibility(View.VISIBLE);
                    clearInputFields();
                    return;
                }

                if (!pwd.equals(confirm)) {
                    tvAuthError.setText("Passwords do not match.");
                    tvAuthError.setVisibility(View.VISIBLE);
                    clearInputFields();
                    return;
                }

                boolean success = AppPasswordManager.setPassword(authPrefs, pwd);
                clearInputFields();

                if (success) {
                    AppPasswordManager.setUnlocked(true);
                    unlockAndShowApp();
                } else {
                    tvAuthError.setText("Failed to save password. Try again.");
                    tvAuthError.setVisibility(View.VISIBLE);
                }
            });
        } else {
            // Future Launch Flow: Enter SafeShield Password
            tvAuthTitle.setText("Enter SafeShield Password");
            tvAuthDesc.setText("Enter your password to unlock SafeShield.");
            etAuthPassword.setHint("Password");
            etAuthConfirmPassword.setVisibility(View.GONE);
            btnAuthAction.setText("Unlock");

            btnAuthAction.setOnClickListener(v -> {
                String pwd = etAuthPassword.getText().toString();

                if (pwd.trim().isEmpty()) {
                    tvAuthError.setText("Incorrect password.");
                    tvAuthError.setVisibility(View.VISIBLE);
                    clearInputFields();
                    return;
                }

                boolean verified = AppPasswordManager.verifyPassword(authPrefs, pwd);
                clearInputFields();

                if (verified) {
                    AppPasswordManager.setUnlocked(true);
                    unlockAndShowApp();
                } else {
                    tvAuthError.setText("Incorrect password.");
                    tvAuthError.setVisibility(View.VISIBLE);
                }
            });
        }
    }

    private void unlockAndShowApp() {
        getWindow().clearFlags(WindowManager.LayoutParams.FLAG_SECURE);

        layoutAuthContainer.setVisibility(View.GONE);
        fragmentContainer.setVisibility(View.VISIBLE);
        navDivider.setVisibility(View.VISIBLE);
        bottomNavigation.setVisibility(View.VISIBLE);

        if (getSupportFragmentManager().findFragmentById(R.id.fragment_container) == null) {
            loadFragment(new HomeFragment(), false);
        }
        handleIntent(getIntent());
    }

    private void clearInputFields() {
        if (etAuthPassword != null) {
            etAuthPassword.setText("");
        }
        if (etAuthConfirmPassword != null) {
            etAuthConfirmPassword.setText("");
        }
    }

    @Override
    public void onBackPressed() {
        if (!AppPasswordManager.isUnlocked()) {
            // If locked, back button closes the application
            finish();
        } else {
            super.onBackPressed();
        }
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        if (AppPasswordManager.isUnlocked()) {
            handleIntent(intent);
        }
    }

    private void handleIntent(Intent intent) {
        if (intent == null) return;
        if (intent.getBooleanExtra("extra_show_analysis", false)) {
            SecurityResult result = (SecurityResult) intent.getSerializableExtra("extra_security_result");
            String scannedText = intent.getStringExtra("extra_scanned_text");
            if (result != null) {
                showScanResult(result, scannedText);
            }
        }
    }

    /**
     * Programmatically switches bottom navigation tab.
     */
    public void switchToTab(int menuItemId) {
        bottomNavigation.setSelectedItemId(menuItemId);
    }

    /**
     * Transition the container frame to show detailed scan results.
     */
    public void showScanResult(SecurityResult result) {
        showScanResult(result, null);
    }

    public void showScanResult(SecurityResult result, String scannedText) {
        ScanResultFragment fragment = ScanResultFragment.newInstance(result, scannedText);
        showScanResult(fragment);
    }

    public void showScanResult(Fragment fragment) {
        loadFragment(fragment, true);
    }

    /**
     * Resets dashboard scores and updates visible panels.
     */
    public void resetMainScores() {
        Fragment current = getSupportFragmentManager().findFragmentById(R.id.fragment_container);
        if (current instanceof HomeFragment) {
            ((HomeFragment) current).onResume();
        } else if (current instanceof HistoryFragment) {
            ((HistoryFragment) current).onResume();
        }
    }

    private void loadFragment(Fragment fragment, boolean addToBackStack) {
        FragmentTransaction transaction = getSupportFragmentManager().beginTransaction();
        transaction.replace(R.id.fragment_container, fragment);
        if (addToBackStack) {
            transaction.addToBackStack(null);
        }
        transaction.commit();
    }
}
