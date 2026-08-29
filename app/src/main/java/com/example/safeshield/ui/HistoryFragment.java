package com.example.safeshield.ui;

import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.TextView;
import android.widget.Toast;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.fragment.app.Fragment;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;

import com.example.safeshield.R;
import com.example.safeshield.db.ScanHistoryDbHelper;
import com.example.safeshield.model.RiskLevel;
import com.example.safeshield.model.SecurityResult;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;

public class HistoryFragment extends Fragment {

    private ScanHistoryDbHelper dbHelper;
    private RecyclerView rvHistoryList;
    private View layoutHistoryEmpty;
    private Button btnClearHistory;
    
    private HistoryListAdapter listAdapter;
    private List<ScanHistoryDbHelper.HistoricalScan> scanHistoryList = new ArrayList<>();

    @Nullable
    @Override
    public View onCreateView(@NonNull LayoutInflater inflater, @Nullable ViewGroup container, @Nullable Bundle savedInstanceState) {
        return inflater.inflate(R.layout.fragment_history, container, false);
    }

    @Override
    public void onViewCreated(@NonNull View view, @Nullable Bundle savedInstanceState) {
        super.onViewCreated(view, savedInstanceState);

        dbHelper = ScanHistoryDbHelper.getInstance(requireContext());
        
        rvHistoryList = view.findViewById(R.id.rv_history_list);
        layoutHistoryEmpty = view.findViewById(R.id.layout_history_empty);
        btnClearHistory = view.findViewById(R.id.btn_clear_history_log);

        rvHistoryList.setLayoutManager(new LinearLayoutManager(getContext()));
        listAdapter = new HistoryListAdapter();
        rvHistoryList.setAdapter(listAdapter);

        btnClearHistory.setOnClickListener(v -> {
            if (scanHistoryList.isEmpty()) {
                Toast.makeText(getContext(), "History is already empty.", Toast.LENGTH_SHORT).show();
                return;
            }
            dbHelper.clearHistory();
            loadHistoryLog();
            Toast.makeText(getContext(), "Scan history log cleared.", Toast.LENGTH_SHORT).show();
            // Refresh main dashboard score if parent activity is MainActivity
            if (getActivity() instanceof MainActivity) {
                ((MainActivity) getActivity()).resetMainScores();
            }
        });

        loadHistoryLog();
    }

    @Override
    public void onResume() {
        super.onResume();
        loadHistoryLog();
    }

    private void loadHistoryLog() {
        scanHistoryList = dbHelper.getAllScans();
        if (scanHistoryList.isEmpty()) {
            layoutHistoryEmpty.setVisibility(View.VISIBLE);
            rvHistoryList.setVisibility(View.GONE);
        } else {
            layoutHistoryEmpty.setVisibility(View.GONE);
            rvHistoryList.setVisibility(View.VISIBLE);
            listAdapter.notifyDataSetChanged();
        }
    }

    private class HistoryListAdapter extends RecyclerView.Adapter<HistoryViewHolder> {

        @NonNull
        @Override
        public HistoryViewHolder onCreateViewHolder(@NonNull ViewGroup parent, int viewType) {
            View v = LayoutInflater.from(parent.getContext()).inflate(R.layout.item_history, parent, false);
            return new HistoryViewHolder(v);
        }

        @Override
        public void onBindViewHolder(@NonNull HistoryViewHolder holder, int position) {
            ScanHistoryDbHelper.HistoricalScan scan = scanHistoryList.get(position);
            SecurityResult result = scan.getResult();

            holder.tvType.setText(scan.getScanType() + " Scan");
            holder.tvScore.setText("Score: " + result.getRiskScore() + "/100");
            holder.tvSummary.setText(result.getReason());
            
            SimpleDateFormat sdf = new SimpleDateFormat("MMM d, yyyy - h:mm a", Locale.getDefault());
            holder.tvTime.setText(sdf.format(new Date(result.getTimestamp())));

            RiskLevel lvl = result.getRiskLevel();
            holder.tvLevel.setText(lvl.getDisplayName());

            // Set color corresponding to risk level
            int colorRes = R.color.text_secondary;
            if (lvl == RiskLevel.SAFE || lvl == RiskLevel.LOW) {
                colorRes = R.color.color_low;
            } else if (lvl == RiskLevel.SUSPICIOUS || lvl == RiskLevel.MEDIUM) {
                colorRes = R.color.color_medium;
            } else if (lvl == RiskLevel.DANGEROUS || lvl == RiskLevel.HIGH) {
                colorRes = R.color.color_high;
            } else if (lvl == RiskLevel.CRITICAL) {
                colorRes = R.color.color_critical;
            }
            holder.tvLevel.setTextColor(getResources().getColor(colorRes));

            holder.itemView.setOnClickListener(v -> {
                if (getActivity() instanceof MainActivity) {
                    ((MainActivity) getActivity()).showScanResult(result);
                }
            });
        }

        @Override
        public int getItemCount() {
            return scanHistoryList.size();
        }
    }

    private static class HistoryViewHolder extends RecyclerView.ViewHolder {
        TextView tvTime;
        TextView tvScore;
        TextView tvType;
        TextView tvLevel;
        TextView tvSummary;

        public HistoryViewHolder(@NonNull View itemView) {
            super(itemView);
            tvTime = itemView.findViewById(R.id.tv_hist_item_time);
            tvScore = itemView.findViewById(R.id.tv_hist_item_score);
            tvType = itemView.findViewById(R.id.tv_hist_item_type);
            tvLevel = itemView.findViewById(R.id.tv_hist_item_level);
            tvSummary = itemView.findViewById(R.id.tv_hist_item_summary);
        }
    }
}
