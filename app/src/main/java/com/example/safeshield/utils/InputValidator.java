package com.example.safeshield.utils;

/**
 * Basic secure coding utilities to validate user/system inputs.
 */
public class InputValidator {

    private static final int MAX_INPUT_LENGTH = 10000; // Limit scan size to avoid Dos/OOM

    /**
     * Validates raw input strings for safety, length and emptiness.
     *
     * @param content the scanned content.
     * @return true if safe to process, false otherwise.
     */
    public static boolean isValidInput(String content) {
        if (content == null) {
            return false;
        }
        
        String trimmed = content.trim();
        if (trimmed.isEmpty()) {
            return false;
        }

        // Avoid denial-of-service/OOM on excessively long buffer streams
        if (trimmed.length() > MAX_INPUT_LENGTH) {
            return false;
        }

        return true;
    }
}
