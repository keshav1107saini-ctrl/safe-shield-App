package com.example.safeshield.security;

import android.content.SharedPreferences;

import java.util.HashMap;
import java.util.Map;
import java.util.Set;

/**
 * In-memory SharedPreferences implementation for unit tests.
 * No Android runtime required.
 */
public class MockSharedPreferences implements SharedPreferences {

    private final Map<String, Object> store = new HashMap<>();

    @Override public Map<String, ?> getAll() { return new HashMap<>(store); }
    @Override public String getString(String k, String d) { return store.containsKey(k) ? (String) store.get(k) : d; }
    @Override public Set<String> getStringSet(String k, Set<String> d) { return d; }
    @Override public int getInt(String k, int d) { return store.containsKey(k) ? (int) store.get(k) : d; }
    @Override public long getLong(String k, long d) { return store.containsKey(k) ? (long) store.get(k) : d; }
    @Override public float getFloat(String k, float d) { return store.containsKey(k) ? (float) store.get(k) : d; }
    @Override public boolean getBoolean(String k, boolean d) { return store.containsKey(k) ? (boolean) store.get(k) : d; }
    @Override public boolean contains(String k) { return store.containsKey(k); }

    @Override
    public Editor edit() {
        return new Editor() {
            final Map<String, Object> pending = new HashMap<>();
            final java.util.Set<String> removals = new java.util.HashSet<>();
            boolean clearAll = false;

            @Override public Editor putString(String k, String v)  { pending.put(k, v); return this; }
            @Override public Editor putStringSet(String k, Set<String> v) { pending.put(k, v); return this; }
            @Override public Editor putInt(String k, int v)    { pending.put(k, v); return this; }
            @Override public Editor putLong(String k, long v)  { pending.put(k, v); return this; }
            @Override public Editor putFloat(String k, float v){ pending.put(k, v); return this; }
            @Override public Editor putBoolean(String k, boolean v) { pending.put(k, v); return this; }
            @Override public Editor remove(String k) { removals.add(k); return this; }
            @Override public Editor clear() { clearAll = true; return this; }

            @Override public boolean commit() { apply(); return true; }

            @Override public void apply() {
                if (clearAll) store.clear();
                store.keySet().removeAll(removals);
                store.putAll(pending);
            }
        };
    }

    @Override public void registerOnSharedPreferenceChangeListener(OnSharedPreferenceChangeListener l) {}
    @Override public void unregisterOnSharedPreferenceChangeListener(OnSharedPreferenceChangeListener l) {}
}
