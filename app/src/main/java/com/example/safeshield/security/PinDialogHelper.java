package com.example.safeshield.security;

import android.app.AlertDialog;
import android.content.Context;
import android.content.SharedPreferences;
import android.os.CountDownTimer;
import android.text.InputFilter;
import android.text.InputType;
import android.util.Log;
import android.view.LayoutInflater;
import android.view.View;
import android.view.WindowManager;
import android.view.inputmethod.EditorInfo;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.util.Locale;
import java.util.concurrent.TimeUnit;

/**
 * Utility class for building and displaying Protection Lock PIN dialogs.
 *
 * All dialogs are built programmatically to avoid extra layout files.
 * PIN values are cleared from EditText fields as soon as they are read.
 */
public class PinDialogHelper {

    private static final String TAG = "SafeShield.PinDialog";

    public interface PinSetupCallback {
        void onPinSet(boolean success);
        void onCancelled();
    }

    public interface PinVerifyCallback {
        void onVerified();
        void onCancelled();
    }

    public interface ResetCallback {
        void onResetConfirmed();
        void onCancelled();
    }

    // ────────────────────────────────────────────────────────────────────────────
    // Show PIN Setup Dialog (Create / Change PIN)
    // ────────────────────────────────────────────────────────────────────────────

    public static void showPinSetup(Context context, SharedPreferences pinPrefs, PinSetupCallback callback) {
        LinearLayout layout = buildPinLayout(context);
        EditText etPin     = (EditText) layout.getChildAt(1);
        EditText etConfirm = (EditText) layout.getChildAt(3);
        TextView tvError   = (TextView) layout.getChildAt(4);

        etPin.setHint("Enter PIN (4–8 digits)");
        etConfirm.setHint("Confirm PIN");
        etConfirm.setVisibility(View.VISIBLE);
        ((TextView) layout.getChildAt(0)).setText("Create Protection Lock PIN");
        ((TextView) layout.getChildAt(2)).setText("Confirm PIN");
        layout.getChildAt(2).setVisibility(View.VISIBLE);

        AlertDialog dialog = new AlertDialog.Builder(context)
            .setView(layout)
            .setCancelable(false)
            .setPositiveButton("Enable Lock", null) // set below to control dismiss
            .setNegativeButton("Cancel", (d, w) -> {
                clearFields(etPin, etConfirm);
                if (callback != null) callback.onCancelled();
            })
            .create();

        // Prevent screenshot of PIN dialog
        if (dialog.getWindow() != null) {
            dialog.getWindow().setFlags(
                WindowManager.LayoutParams.FLAG_SECURE,
                WindowManager.LayoutParams.FLAG_SECURE);
        }

        dialog.setOnShowListener(d -> {
            Button btn = dialog.getButton(AlertDialog.BUTTON_POSITIVE);
            btn.setOnClickListener(v -> {
                String pin1 = etPin.getText().toString();
                String pin2 = etConfirm.getText().toString();

                if (pin1.length() < 4 || pin1.length() > 8) {
                    tvError.setText("PIN must be 4–8 digits");
                    tvError.setVisibility(View.VISIBLE);
                    clearFields(etPin, etConfirm);
                    return;
                }
                if (!pin1.equals(pin2)) {
                    tvError.setText("PINs do not match");
                    tvError.setVisibility(View.VISIBLE);
                    clearFields(etPin, etConfirm);
                    return;
                }

                boolean ok = PinManager.setPin(pinPrefs, pin1);
                clearFields(etPin, etConfirm); // zero fields immediately after reading
                // pin1/pin2 go out of scope here

                if (ok) {
                    dialog.dismiss();
                    if (callback != null) callback.onPinSet(true);
                } else {
                    tvError.setText("Failed to save PIN. Try again.");
                    tvError.setVisibility(View.VISIBLE);
                }
            });
        });

        dialog.show();
    }

    // ────────────────────────────────────────────────────────────────────────────
    // Show PIN Verify Dialog (Enter existing PIN to unlock)
    // ────────────────────────────────────────────────────────────────────────────

    public static void showPinVerify(Context context, SharedPreferences pinPrefs, PinVerifyCallback callback) {
        // Check lockout immediately before showing the dialog
        long remaining = PinManager.getRemainingLockoutMs(pinPrefs);
        if (remaining > 0) {
            showLockoutMessage(context, pinPrefs, remaining, callback);
            return;
        }

        LinearLayout layout = buildPinLayout(context);
        EditText etPin   = (EditText) layout.getChildAt(1);
        TextView tvError = (TextView) layout.getChildAt(4);
        ((TextView) layout.getChildAt(0)).setText("Protection Lock");
        etPin.setHint("Enter SafeShield PIN");
        layout.getChildAt(2).setVisibility(View.GONE);
        layout.getChildAt(3).setVisibility(View.GONE);

        // Countdown timer reference (to cancel when dismissed)
        CountDownTimer[] timerRef = {null};

        AlertDialog dialog = new AlertDialog.Builder(context)
            .setView(layout)
            .setCancelable(true)
            .setPositiveButton("Unlock", null)
            .setNegativeButton("Cancel", (d, w) -> {
                clearFields(etPin);
                if (timerRef[0] != null) timerRef[0].cancel();
                if (callback != null) callback.onCancelled();
            })
            .setNeutralButton("Forgot PIN?", (d, w) -> {
                clearFields(etPin);
                if (timerRef[0] != null) timerRef[0].cancel();
                showForgotPin(context, pinPrefs, new ResetCallback() {
                    @Override public void onResetConfirmed() {
                        if (callback != null) callback.onCancelled();
                    }
                    @Override public void onCancelled() {
                        // Re-show verify dialog
                        showPinVerify(context, pinPrefs, callback);
                    }
                });
            })
            .create();

        if (dialog.getWindow() != null) {
            dialog.getWindow().setFlags(
                WindowManager.LayoutParams.FLAG_SECURE,
                WindowManager.LayoutParams.FLAG_SECURE);
        }

        dialog.setOnShowListener(d -> {
            Button btn = dialog.getButton(AlertDialog.BUTTON_POSITIVE);
            btn.setOnClickListener(v -> {
                String pin = etPin.getText().toString();
                PinManager.VerifyResult result = PinManager.verifyPin(pinPrefs, pin);
                clearFields(etPin); // zero immediately

                switch (result.status) {
                    case SUCCESS:
                        tvError.setVisibility(View.GONE);
                        dialog.dismiss();
                        if (callback != null) callback.onVerified();
                        break;

                    case LOCKED_OUT:
                        btn.setEnabled(false);
                        startLockoutCountdown(tvError, result.lockoutRemainingMs, btn, timerRef);
                        break;

                    case FAILURE:
                        if (result.lockoutRemainingMs > 0) {
                            // Just became locked out
                            btn.setEnabled(false);
                            startLockoutCountdown(tvError, result.lockoutRemainingMs, btn, timerRef);
                        } else {
                            String msg = result.attemptsRemaining > 0
                                ? "Incorrect PIN. " + result.attemptsRemaining + " attempt(s) remaining before lockout."
                                : "Incorrect PIN.";
                            tvError.setText(msg);
                            tvError.setVisibility(View.VISIBLE);
                        }
                        break;

                    default:
                        tvError.setText("No PIN is set.");
                        tvError.setVisibility(View.VISIBLE);
                        break;
                }
            });
        });

        dialog.setOnDismissListener(d -> {
            if (timerRef[0] != null) timerRef[0].cancel();
        });

        dialog.show();
    }

    // ────────────────────────────────────────────────────────────────────────────
    // Forgot PIN — confirm reset, then set new PIN
    // ────────────────────────────────────────────────────────────────────────────

    public static void showForgotPin(Context context, SharedPreferences pinPrefs, ResetCallback callback) {
        new AlertDialog.Builder(context)
            .setTitle("Forgot SafeShield PIN?")
            .setMessage("Resetting your Protection Lock will remove your PIN.\n\n" +
                        "Your security event history will remain intact.\n\n" +
                        "You will need to create a new PIN to re-enable Protection Lock.")
            .setCancelable(true)
            .setPositiveButton("Continue Recovery", (d, w) -> {
                // After confirmation, clear the PIN
                PinManager.clearPin(pinPrefs);
                Log.d(TAG, "PIN reset via Forgot PIN flow");

                // Now prompt for a new PIN immediately
                showPinSetup(context, pinPrefs, new PinSetupCallback() {
                    @Override public void onPinSet(boolean success) {
                        if (callback != null) callback.onResetConfirmed();
                    }
                    @Override public void onCancelled() {
                        // User cancelled new PIN setup — lock stays disabled
                        if (callback != null) callback.onCancelled();
                    }
                });
            })
            .setNegativeButton("Cancel", (d, w) -> {
                if (callback != null) callback.onCancelled();
            })
            .show();
    }

    // ────────────────────────────────────────────────────────────────────────────
    // Private helpers
    // ────────────────────────────────────────────────────────────────────────────

    /** Build the PIN entry layout programmatically. Children at fixed indices:
     * 0 = title TextView
     * 1 = etPin  (EditText)
     * 2 = confirm label (TextView)
     * 3 = etConfirm (EditText, hidden by default)
     * 4 = tvError (TextView, hidden by default)
     */
    private static LinearLayout buildPinLayout(Context context) {
        LinearLayout layout = new LinearLayout(context);
        layout.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(context, 24);
        layout.setPadding(pad, pad, pad, pad);

        TextView tvTitle = new TextView(context);
        tvTitle.setTextSize(16f);
        tvTitle.setPadding(0, 0, 0, dp(context, 16));
        layout.addView(tvTitle);

        EditText etPin = new EditText(context);
        etPin.setInputType(InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_VARIATION_PASSWORD);
        etPin.setFilters(new InputFilter[]{new InputFilter.LengthFilter(8)});
        etPin.setImeOptions(EditorInfo.IME_ACTION_NEXT);
        etPin.setPadding(0, dp(context, 8), 0, dp(context, 8));
        layout.addView(etPin);

        TextView tvConfirmLabel = new TextView(context);
        tvConfirmLabel.setText("Confirm PIN");
        tvConfirmLabel.setPadding(0, dp(context, 12), 0, 0);
        tvConfirmLabel.setVisibility(View.GONE);
        layout.addView(tvConfirmLabel);

        EditText etConfirm = new EditText(context);
        etConfirm.setInputType(InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_VARIATION_PASSWORD);
        etConfirm.setFilters(new InputFilter[]{new InputFilter.LengthFilter(8)});
        etConfirm.setImeOptions(EditorInfo.IME_ACTION_DONE);
        etConfirm.setPadding(0, dp(context, 8), 0, dp(context, 8));
        etConfirm.setVisibility(View.GONE);
        layout.addView(etConfirm);

        TextView tvError = new TextView(context);
        tvError.setTextColor(0xFFE53935); // material red
        tvError.setTextSize(12f);
        tvError.setPadding(0, dp(context, 8), 0, 0);
        tvError.setVisibility(View.GONE);
        layout.addView(tvError);

        return layout;
    }

    private static void startLockoutCountdown(TextView tvError, long remainingMs,
                                               Button unlockBtn, CountDownTimer[] timerRef) {
        if (timerRef[0] != null) timerRef[0].cancel();
        timerRef[0] = new CountDownTimer(remainingMs, 1000) {
            @Override public void onTick(long msUntilFinished) {
                long s = TimeUnit.MILLISECONDS.toSeconds(msUntilFinished);
                String msg = s >= 60
                    ? String.format(Locale.getDefault(), "Too many attempts. Try again in %d min %02d sec.", s / 60, s % 60)
                    : String.format(Locale.getDefault(), "Too many attempts. Try again in %d sec.", s);
                tvError.setText(msg);
                tvError.setVisibility(View.VISIBLE);
            }
            @Override public void onFinish() {
                tvError.setText("You may try again.");
                tvError.setVisibility(View.VISIBLE);
                if (unlockBtn != null) unlockBtn.setEnabled(true);
            }
        }.start();
    }

    private static void showLockoutMessage(Context context, SharedPreferences pinPrefs,
                                            long remainingMs, PinVerifyCallback callback) {
        long s = TimeUnit.MILLISECONDS.toSeconds(remainingMs);
        String msg = s >= 60
            ? String.format(Locale.getDefault(),
                "Too many incorrect PIN attempts.\n\nTry again in %d min %02d sec.", s / 60, s % 60)
            : String.format(Locale.getDefault(),
                "Too many incorrect PIN attempts.\n\nTry again in %d seconds.", s);

        new AlertDialog.Builder(context)
            .setTitle("Protection Lock")
            .setMessage(msg)
            .setPositiveButton("OK", (d, w) -> {
                if (callback != null) callback.onCancelled();
            })
            .setCancelable(false)
            .show();
    }

    private static void clearFields(EditText... fields) {
        for (EditText f : fields) {
            if (f != null) {
                f.setText("");
            }
        }
    }

    private static int dp(Context context, int value) {
        return (int) (value * context.getResources().getDisplayMetrics().density);
    }
}
