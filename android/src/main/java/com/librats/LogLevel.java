package com.librats;

/** Process-global logging verbosity ({@code rats_log_level_t}). */
public enum LogLevel {
    DEBUG(0),
    INFO(1),
    WARN(2),
    ERROR(3);

    private final int value;

    LogLevel(int value) {
        this.value = value;
    }

    /** @return the numeric {@code rats_log_level_t} value. */
    public int value() {
        return value;
    }

    /** @return the constant for a {@code rats_log_level_t} value; {@link #ERROR} if unknown. */
    public static LogLevel fromValue(int value) {
        for (LogLevel l : values()) {
            if (l.value == value) return l;
        }
        return ERROR;
    }
}
