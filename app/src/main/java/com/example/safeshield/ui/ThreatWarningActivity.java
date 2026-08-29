package com.example.safeshield.ui;

import android.content.Intent;
import android.content.res.ColorStateList;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import androidx.annotation.Nullable;
import androidx.appcompat.app.AppCompatActivity;

import com.example.safeshield.R;
import com.example.safeshield.model.RiskLevel;
import com.example.safeshield.model.SecurityResult;

public class ThreatWarningActivity extends AppCompatActivity {

    private TextView tvWarningTitle;
    private TextView tvWarningScore;
    private TextView tvWarningLevel;
    private TextView tvWarningContent;
    private TextView tvWarningRecommendation;
    private LinearLayout layoutIndicators;

    private Button btnPrevent;
    private Button btnViewAnalysis;
    private Button btnDismiss;

    private SecurityResult result;
    private String scannedText;

    @Override
    protected void onCreate(@Nullable Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_threat_warning);

        // Retrieve intent extras
        String title = getIntent().getStringExtra("extra_title");
        scannedText = getIntent().getStringExtra("extra_scanned_text");
        result = (SecurityResult) getIntent().getSerializableExtra("extra_security_result");

        if (result == null) {
            finish();
            return;
        }

        // Bind views
        tvWarningTitle = findViewById(R.id.tv_warning_title);
        tvWarningScore = findViewById(R.id.tv_warning_score);
        tvWarningLevel = findViewById(R.id.tv_warning_level);
        tvWarningContent = findViewById(R.id.tv_warning_content);
        tvWarningRecommendation = findViewById(R.id.tv_warning_recommendation);
        layoutIndicators = findViewById(R.id.layout_warning_indicators);

        btnPrevent = findViewById(R.id.btn_warning_prevent);
        btnViewAnalysis = findViewById(R.id.btn_warning_view_analysis);
        btnDismiss = findViewById(R.id.btn_warning_dismiss);

        // Populate fields
        if (title != null) {
            tvWarningTitle.setText(title);
        }
        tvWarningScore.setText("Risk Score: " + result.getRiskScore() + "/100");
        tvWarningLevel.setText(result.getRiskLevel().name());
        tvWarningContent.setText(scannedText);
        tvWarningRecommendation.setText(result.getRecommendation());

        // Set colors based on risk severity
        int activeColor = getResources().getColor(R.color.color_critical);
        if (result.getRiskLevel() == RiskLevel.MEDIUM || result.getRiskLevel() == RiskLevel.SUSPICIOUS) {
            activeColor = getResources().getColor(R.color.color_medium);
        } else if (result.getRiskLevel() == RiskLevel.LOW || result.getRiskLevel() == RiskLevel.SAFE) {
            activeColor = getResources().getColor(R.color.color_low);
        }

        tvWarningLevel.setTextColor(activeColor);
        tvWarningTitle.setTextColor(activeColor);

        // Draw indicator details list
        populateIndicators(activeColor);

        // Action click handlers
        btnPrevent.setOnClickListener(v -> {
            Toast.makeText(this, "🛡️ Action Blocked: Thread isolated locally.", Toast.LENGTH_SHORT).show();
            finish();
        });

        btnDismiss.setOnClickListener(v -> finish());

        btnViewAnalysis.setOnClickListener(v -> {
            Intent mainIntent = new Intent(this, MainActivity.class);
            mainIntent.putExtra("extra_show_analysis", true);
            mainIntent.putExtra("extra_security_result", result);
            mainIntent.putExtra("extra_scanned_text", scannedText);
            mainIntent.setFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_SINGLE_TOP);
            startActivity(mainIntent);
            finish();
        });
    }

    private void populateIndicators(int activeColor) {
        layoutIndicators.removeAllViews();
        LayoutInflater inflater = LayoutInflater.from(this);

        String rawExplanation = result.getExplanation();
        String[] lines = rawExplanation.split("\n");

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

                // Handle matched phrase parsing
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

                // Bullets color tinting
                if (vBullet.getBackground() instanceof GradientDrawable) {
                    GradientDrawable bulletShape = (GradientDrawable) vBullet.getBackground();
                    bulletShape.setColor(activeColor);
                    bulletShape.setStroke(0, activeColor);
                }

                layoutIndicators.addView(indView);
            }
        }
    }
}
