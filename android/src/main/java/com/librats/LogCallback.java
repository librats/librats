package com.librats;

/**
 * Handed every log record of the library, in place of logcat.
 *
 * <p>Set with {@link RatsNode#setLogCallback(LogCallback)}. Runs on the thread that
 * logged, one call at a time: keep it short and call nothing of librats from it.</p>
 */
@FunctionalInterface
public interface LogCallback {
    /**
     * @param level    how severe the record is
     * @param category the module that logged, {@code "rats.<module>"}
     * @param message  one line of text
     */
    void onLog(LogLevel level, String category, String message);
}
