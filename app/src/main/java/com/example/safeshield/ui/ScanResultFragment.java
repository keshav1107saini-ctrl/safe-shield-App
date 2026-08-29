package com.example.safeshield.ui;

import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.fragment.app.Fragment;

import com.example.safeshield.R;
import com.example.safeshield.model.RiskLevel;
import com.example.safeshield.model.SecurityResult;

public class ScanResultFragment extends Fragment {

    private static final String ARG_RESULT = "scan_result";
    private static final String ARG_SCANNED_TEXT = "scanned_text";
    private static final String ARG_SOURCE_PKG = "source_package";

    private SecurityResult result;
    private String scannedText;
    private String sourcePkg;

    private View vResultIconBg;
    private ImageView ivResultIcon;
    private TextView tvResultLevel;
    private TextView tvResultScore;
    private TextView tvResultSummary;
    private LinearLayout layoutIndicators;
    private TextView tvResultRecommendations;

    // Audited Content Views
    private View cardAuditedData;
    private TextView tvScannedText;
    private View layoutScannedUrl;
    private TextView tvScannedUrl;

    // Source App Views
    private View cardSourceApp;
    private ImageView ivSourceIcon;
    private TextView tvSourceName;
    private TextView tvSourcePkg;

    private Button btnScanAgain;
    private Button btnDashboard;

    public static ScanResultFragment newInstance(SecurityResult result) {
        return newInstance(result, null, null);
    }

    public static ScanResultFragment newInstance(SecurityResult result, String scannedText) {
        return newInstance(result, scannedText, null);
    }

    public static ScanResultFragment newInstance(SecurityResult result, String scannedText, String sourcePkg) {
        ScanResultFragment fragment = new ScanResultFragment();
        Bundle args = new Bundle();
        args.putSerializable(ARG_RESULT, result);
        args.putString(ARG_SCANNED_TEXT, scannedText);
        args.putString(ARG_SOURCE_PKG, sourcePkg);
        fragment.setArguments(args);
        return fragment;
    }

    @Override
    public void onCreate(@Nullable Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        if (getArguments() != null) {
            result = (SecurityResult) getArguments().getSerializable(ARG_RESULT);
            scannedText = getArguments().getString(ARG_SCANNED_TEXT);
            sourcePkg = getArguments().getString(ARG_SOURCE_PKG);
        }
    }

    @Nullable
    @Override
    public View onCreateView(@NonNull LayoutInflater inflater, @Nullable ViewGroup container, @Nullable Bundle savedInstanceState) {
        return inflater.inflate(R.layout.fragment_scan_result, container, false);
    }

    @Override
    public void onViewCreated(@NonNull View view, @Nullable Bundle savedInstanceState) {
        super.onViewCreated(view, savedInstanceState);

        if (result == null) return;

        // Bind Views
        vResultIconBg = view.findViewById(R.id.v_result_icon_bg);
        ivResultIcon = view.findViewById(R.id.iv_result_icon);
        tvResultLevel = view.findViewById(R.id.tv_result_level);
        tvResultScore = view.findViewById(R.id.tv_result_score);
        tvResultSummary = view.findViewById(R.id.tv_result_summary);
        layoutIndicators = view.findViewById(R.id.layout_indicators_container);
        tvResultRecommendations = view.findViewById(R.id.tv_result_recommendations);

        // Bind Audited Content Views
        cardAuditedData = view.findViewById(R.id.card_result_audited_data);
        tvScannedText = view.findViewById(R.id.tv_result_scanned_text);
        layoutScannedUrl = view.findViewById(R.id.layout_result_scanned_url_container);
        tvScannedUrl = view.findViewById(R.id.tv_result_scanned_url);

        // Bind Source App Views
        cardSourceApp = view.findViewById(R.id.card_result_source_app);
        ivSourceIcon = view.findViewById(R.id.iv_result_source_icon);
        tvSourceName = view.findViewById(R.id.tv_result_source_name);
        tvSourcePkg = view.findViewById(R.id.tv_result_source_pkg);

        btnScanAgain = view.findViewById(R.id.btn_result_scan_again);
        btnDashboard = view.findViewById(R.id.btn_result_dashboard);

        btnScanAgain.setOnClickListener(v -> {
            if (getActivity() instanceof MainActivity) {
                ((MainActivity) getActivity()).switchToTab(R.id.nav_scan);
            }
        });

        btnDashboard.setOnClickListener(v -> {
            if (getActivity() instanceof MainActivity) {
                ((MainActivity) getActivity()).switchToTab(R.id.nav_home);
            }
        });

        renderScanResult();
    }

    private void renderScanResult() {
        // Bind Source Application Card details
        if (sourcePkg != null && !sourcePkg.trim().isEmpty() && getContext() != null) {
            cardSourceApp.setVisibility(View.VISIBLE);
            tvSourcePkg.setText(sourcePkg);
            try {
                PackageManager pm = getContext().getPackageManager();
                ApplicationInfo ai = pm.getApplicationInfo(sourcePkg, 0);
                String appLabel = pm.getApplicationLabel(ai).toString();
                tvSourceName.setText(appLabel);
                ivSourceIcon.setImageDrawable(pm.getApplicationIcon(ai));
            } catch (Exception e) {
                tvSourceName.setText("Messaging App (" + sourcePkg + ")");
                ivSourceIcon.setImageResource(R.mipmap.ic_launcher);
            }
        } else {
            cardSourceApp.setVisibility(View.GONE);
        }

        RiskLevel lvl = result.getRiskLevel();
        int score = result.getRiskScore();

        tvResultLevel.setText(lvl.getDisplayName());
        tvResultScore.setText("Risk Score: " + score + " / 100");
        tvResultSummary.setText(result.getReason());
        tvResultRecommendations.setText(result.getRecommendation());

        // Define colors and icons based on risk level
        int colorRes = R.color.text_secondary;
        int iconRes = R.drawable.ic_shield_scan;

        if (lvl == RiskLevel.SAFE || lvl == RiskLevel.LOW) {
            colorRes = R.color.color_low;
            iconRes = R.drawable.ic_home; // Fallback or general icon
        } else if (lvl == RiskLevel.SUSPICIOUS || lvl == RiskLevel.MEDIUM) {
            colorRes = R.color.color_medium;
            iconRes = android.R.drawable.ic_dialog_alert;
        } else if (lvl == RiskLevel.DANGEROUS || lvl == RiskLevel.HIGH) {
            colorRes = R.color.color_high;
            iconRes = android.R.drawable.ic_dialog_alert;
        } else if (lvl == RiskLevel.CRITICAL) {
            colorRes = R.color.color_critical;
            iconRes = android.R.drawable.ic_delete;
        }

        int activeColor = getResources().getColor(colorRes);

        // Update main risk level text and icon
        tvResultLevel.setTextColor(activeColor);
        ivResultIcon.setImageResource(iconRes);
        ivResultIcon.setImageTintList(ColorStateList.valueOf(activeColor));

        // Tint circular border outline
        if (vResultIconBg.getBackground() instanceof GradientDrawable) {
            GradientDrawable border = (GradientDrawable) vResultIconBg.getBackground();
            border.setStroke(4, activeColor);
        }

        // Clear dynamic indicators and build them from explanation bullets
        layoutIndicators.removeAllViews();
        LayoutInflater inflater = LayoutInflater.from(getContext());

        String rawExplanation = result.getExplanation();
        String[] lines = rawExplanation.split("\n");
        boolean parsedAny = false;

        for (String line : lines) {
            String trimmed = line.trim();
            if (trimmed.startsWith("•") || trimmed.startsWith("-")) {
                String content = trimmed.substring(1).trim();
                int colonIndex = content.indexOf(":");
                
                String title;
                String desc;
                if (colonIndex != -1) {
                    title = content.substring(0, colonIndex).trim();
                    desc = content.substring(colonIndex + 1).trim();
                } else {
                    title = "Flagged Indicator";
                    desc = content;
                }

                View indView = inflater.inflate(R.layout.item_indicator, layoutIndicators, false);
                TextView tvTitle = indView.findViewById(R.id.tv_ind_title);
                TextView tvDesc = indView.findViewById(R.id.tv_ind_desc);
                View vBullet = indView.findViewById(R.id.v_ind_bullet);

                // Handle exact matched phrase highlighting ("snippet" | Category)
                int pipeIndex = title.indexOf("|");
                if (pipeIndex != -1) {
                    String snippet = title.substring(0, pipeIndex).trim();
                    String category = title.substring(pipeIndex + 1).trim();
                    tvTitle.setText(snippet);
                    tvDesc.setText("→ " + category + "\n" + desc);
                } else {
                    tvTitle.setText(title);
                    tvDesc.setText(desc);
                }

                // Set bullet color based on risk severity in individual indicator bullets
                int bulletColor = activeColor;
                if (pipeIndex != -1) {
                    // Try parsing bullet color: red for critical/suspicious URL, orange for urgency etc.
                    String category = title.substring(pipeIndex + 1).trim().toLowerCase();
                    if (category.contains("url") || category.contains("suspension")) {
                        bulletColor = getResources().getColor(R.color.color_critical);
                    } else if (category.contains("indicator") || category.contains("financial")) {
                        bulletColor = getResources().getColor(R.color.color_medium);
                    }
                }

                if (vBullet.getBackground() instanceof GradientDrawable) {
                    GradientDrawable bulletShape = (GradientDrawable) vBullet.getBackground();
                    bulletShape.setColor(bulletColor);
                    bulletShape.setStroke(0, bulletColor);
                }

                layoutIndicators.addView(indView);
                parsedAny = true;
            }
        }

        // Fallback if no formatted bullets exist
        if (!parsedAny && !rawExplanation.isEmpty()) {
            View indView = inflater.inflate(R.layout.item_indicator, layoutIndicators, false);
            TextView tvTitle = indView.findViewById(R.id.tv_ind_title);
            TextView tvDesc = indView.findViewById(R.id.tv_ind_desc);
            View vBullet = indView.findViewById(R.id.v_ind_bullet);

            tvTitle.setText("Analysis Details");
            tvDesc.setText(rawExplanation);

            if (vBullet.getBackground() instanceof GradientDrawable) {
                GradientDrawable bulletShape = (GradientDrawable) vBullet.getBackground();
                bulletShape.setColor(activeColor);
                bulletShape.setStroke(0, activeColor);
            }

            layoutIndicators.addView(indView);
        }
        
        // Hide the indicators header if nothing is present
        TextView tvHeader = getView().findViewById(R.id.tv_result_breakdown_title);
        if (tvHeader != null) {
            tvHeader.setVisibility((parsedAny || !rawExplanation.isEmpty()) ? View.VISIBLE : View.GONE);
        }

        // Bind Audited Content details
        if (scannedText != null && !scannedText.trim().isEmpty()) {
            cardAuditedData.setVisibility(View.VISIBLE);
            tvScannedText.setText(scannedText);

            // Extract exact risky URL if present
            java.util.regex.Matcher m = java.util.regex.Pattern.compile("https?://\\S+|www\\.\\S+").matcher(scannedText);
            if (m.find()) {
                String url = m.group();
                layoutScannedUrl.setVisibility(View.VISIBLE);
                tvScannedUrl.setText(url);
            } else {
                // If it is just a plain scanned URL, we can treat the scanned text itself as the URL
                if (scannedText.trim().toLowerCase().startsWith("http://") || 
                    scannedText.trim().toLowerCase().startsWith("https://") ||
                    scannedText.trim().toLowerCase().startsWith("www.")) {
                    layoutScannedUrl.setVisibility(View.VISIBLE);
                    tvScannedUrl.setText(scannedText.trim());
                } else {
                    layoutScannedUrl.setVisibility(View.GONE);
                }
            }
        } else {
            cardAuditedData.setVisibility(View.GONE);
        }
    }
}
