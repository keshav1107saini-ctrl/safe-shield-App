package com.example.safeshield.db;

import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.database.sqlite.SQLiteOpenHelper;

import com.example.safeshield.model.RiskLevel;
import com.example.safeshield.model.SecurityResult;

import org.json.JSONArray;
import org.json.JSONException;

import java.util.ArrayList;
import java.util.List;

public class ScanHistoryDbHelper extends SQLiteOpenHelper {

    private static final String DATABASE_NAME = "safeshield_history.db";
    private static final int DATABASE_VERSION = 1;

    public static final String TABLE_HISTORY = "scan_history";
    public static final String COLUMN_ID = "_id";
    public static final String COLUMN_SCAN_TYPE = "scan_type";
    public static final String COLUMN_RISK_SCORE = "risk_score";
    public static final String COLUMN_RISK_LEVEL = "risk_level";
    public static final String COLUMN_SUMMARY = "summary";
    public static final String COLUMN_INDICATORS = "indicators_json";
    public static final String COLUMN_EXPLANATION = "explanation";
    public static final String COLUMN_RECOMMENDATION = "recommendation";
    public static final String COLUMN_TIMESTAMP = "timestamp";

    private static ScanHistoryDbHelper instance;

    public static synchronized ScanHistoryDbHelper getInstance(Context context) {
        if (instance == null) {
            instance = new ScanHistoryDbHelper(context.getApplicationContext());
        }
        return instance;
    }

    private ScanHistoryDbHelper(Context context) {
        super(context, DATABASE_NAME, null, DATABASE_VERSION);
    }

    @Override
    public void onCreate(SQLiteDatabase db) {
        String CREATE_TABLE = "CREATE TABLE " + TABLE_HISTORY + " ("
                + COLUMN_ID + " INTEGER PRIMARY KEY AUTOINCREMENT, "
                + COLUMN_SCAN_TYPE + " TEXT, "
                + COLUMN_RISK_SCORE + " INTEGER, "
                + COLUMN_RISK_LEVEL + " TEXT, "
                + COLUMN_SUMMARY + " TEXT, "
                + COLUMN_INDICATORS + " TEXT, "
                + COLUMN_EXPLANATION + " TEXT, "
                + COLUMN_RECOMMENDATION + " TEXT, "
                + COLUMN_TIMESTAMP + " INTEGER"
                + ")";
        db.execSQL(CREATE_TABLE);

        String CREATE_CACHE_TABLE = "CREATE TABLE IF NOT EXISTS threat_intel_cache ("
                + "cache_key TEXT PRIMARY KEY, "
                + "reputation TEXT, "
                + "category TEXT, "
                + "timestamp INTEGER, "
                + "expiration INTEGER"
                + ")";
        db.execSQL(CREATE_CACHE_TABLE);
    }

    @Override
    public void onUpgrade(SQLiteDatabase db, int oldVersion, int newVersion) {
        db.execSQL("DROP TABLE IF EXISTS " + TABLE_HISTORY);
        db.execSQL("DROP TABLE IF EXISTS threat_intel_cache");
        onCreate(db);
    }

    /**
     * Inserts or replaces a threat reputation cache record.
     */
    public void insertIntelCache(String key, String reputation, String category) {
        try {
            SQLiteDatabase db = this.getWritableDatabase();
            ContentValues values = new ContentValues();
            values.put("cache_key", key);
            values.put("reputation", reputation);
            values.put("category", category);
            long now = System.currentTimeMillis();
            values.put("timestamp", now);
            // 24 hour TTL
            values.put("expiration", now + (24 * 60 * 60 * 1000L));
            db.insertWithOnConflict("threat_intel_cache", null, values, SQLiteDatabase.CONFLICT_REPLACE);
            db.close();
        } catch (Exception e) {
            // ignore
        }
    }

    /**
     * Returns reputation if cached and not expired.
     */
    public String getCachedReputation(String key) {
        SQLiteDatabase db = this.getReadableDatabase();
        String rep = null;
        Cursor cursor = null;
        try {
            cursor = db.query("threat_intel_cache", new String[]{"reputation", "expiration"},
                    "cache_key = ?", new String[]{key}, null, null, null);
            if (cursor != null && cursor.moveToFirst()) {
                long expiration = cursor.getLong(cursor.getColumnIndexOrThrow("expiration"));
                if (System.currentTimeMillis() < expiration) {
                    rep = cursor.getString(cursor.getColumnIndexOrThrow("reputation"));
                }
            }
        } catch (Exception e) {
            // ignore
        } finally {
            if (cursor != null) cursor.close();
            db.close();
        }
        return rep;
    }

    /**
     * Returns cached threat category if cached and not expired.
     */
    public String getCachedThreatCategory(String key) {
        SQLiteDatabase db = this.getReadableDatabase();
        String cat = null;
        Cursor cursor = null;
        try {
            cursor = db.query("threat_intel_cache", new String[]{"category", "expiration"},
                    "cache_key = ?", new String[]{key}, null, null, null);
            if (cursor != null && cursor.moveToFirst()) {
                long expiration = cursor.getLong(cursor.getColumnIndexOrThrow("expiration"));
                if (System.currentTimeMillis() < expiration) {
                    cat = cursor.getString(cursor.getColumnIndexOrThrow("category"));
                }
            }
        } catch (Exception e) {
            // ignore
        } finally {
            if (cursor != null) cursor.close();
            db.close();
        }
        return cat;
    }

    /**
     * Inserts a scanned security result into the SQLite database.
     */
    public long insertScan(String scanType, SecurityResult result) {
        SQLiteDatabase db = this.getWritableDatabase();
        ContentValues values = new ContentValues();
        values.put(COLUMN_SCAN_TYPE, scanType);
        values.put(COLUMN_RISK_SCORE, result.getRiskScore());
        values.put(COLUMN_RISK_LEVEL, result.getRiskLevel().name());
        values.put(COLUMN_SUMMARY, result.getReason());
        
        // Convert list of indicators to JSON string
        JSONArray indicatorsArray = new JSONArray();
        for (String indicator : result.getIndicators()) {
            indicatorsArray.put(indicator);
        }
        values.put(COLUMN_INDICATORS, indicatorsArray.toString());
        values.put(COLUMN_EXPLANATION, result.getExplanation());
        values.put(COLUMN_RECOMMENDATION, result.getRecommendation());
        values.put(COLUMN_TIMESTAMP, result.getTimestamp());

        long id = db.insert(TABLE_HISTORY, null, values);
        db.close();
        return id;
    }

    /**
     * Retrieve all historical scan records, sorted by timestamp descending.
     */
    public List<HistoricalScan> getAllScans() {
        List<HistoricalScan> list = new ArrayList<>();
        SQLiteDatabase db = this.getReadableDatabase();
        String selectQuery = "SELECT * FROM " + TABLE_HISTORY + " ORDER BY " + COLUMN_TIMESTAMP + " DESC";
        Cursor cursor = db.rawQuery(selectQuery, null);

        if (cursor.moveToFirst()) {
            do {
                int id = cursor.getInt(cursor.getColumnIndexOrThrow(COLUMN_ID));
                String scanType = cursor.getString(cursor.getColumnIndexOrThrow(COLUMN_SCAN_TYPE));
                int score = cursor.getInt(cursor.getColumnIndexOrThrow(COLUMN_RISK_SCORE));
                String levelStr = cursor.getString(cursor.getColumnIndexOrThrow(COLUMN_RISK_LEVEL));
                String summary = cursor.getString(cursor.getColumnIndexOrThrow(COLUMN_SUMMARY));
                String indicatorsJson = cursor.getString(cursor.getColumnIndexOrThrow(COLUMN_INDICATORS));
                String explanation = cursor.getString(cursor.getColumnIndexOrThrow(COLUMN_EXPLANATION));
                String recommendation = cursor.getString(cursor.getColumnIndexOrThrow(COLUMN_RECOMMENDATION));
                long timestamp = cursor.getLong(cursor.getColumnIndexOrThrow(COLUMN_TIMESTAMP));

                RiskLevel level;
                try {
                    level = RiskLevel.valueOf(levelStr);
                } catch (IllegalArgumentException e) {
                    level = RiskLevel.LOW;
                }

                // Parse indicators JSON
                List<String> indicators = new ArrayList<>();
                if (indicatorsJson != null) {
                    try {
                        JSONArray array = new JSONArray(indicatorsJson);
                        for (int i = 0; i < array.length(); i++) {
                            indicators.add(array.getString(i));
                        }
                    } catch (JSONException e) {
                        // ignore
                    }
                }

                SecurityResult result = new SecurityResult(level, score, summary, timestamp, scanType, indicators, explanation, recommendation);
                list.add(new HistoricalScan(id, scanType, result));
            } while (cursor.moveToNext());
        }
        cursor.close();
        db.close();
        return list;
    }

    /**
     * Deletes all scan records in the database history.
     */
    public void clearHistory() {
        SQLiteDatabase db = this.getWritableDatabase();
        db.delete(TABLE_HISTORY, null, null);
        db.close();
    }

    /**
     * Model helper combining database row metadata and SecurityResult.
     */
    public static class HistoricalScan {
        private final int dbId;
        private final String scanType;
        private final SecurityResult result;

        public HistoricalScan(int dbId, String scanType, SecurityResult result) {
            this.dbId = dbId;
            this.scanType = scanType;
            this.result = result;
        }

        public int getDbId() {
            return dbId;
        }

        public String getScanType() {
            return scanType;
        }

        public SecurityResult getResult() {
            return result;
        }
    }
}
