package com.lanlink.util;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

/**
 * Application-wide constants for LanLink v1.1 Hardened Campus Edition.
 */
public final class AppConstants {
    public static final String APP_NAME = "LanLink v1.1 Hardened";
    public static final String APP_VERSION = "1.2.0.0-hardened";

    public static final int DEFAULT_HTTP_PORT = 8080;
    public static final int DEFAULT_DISCOVERY_PORT = 9091;
    public static final int DEFAULT_MAX_THREADS = 32;

    public static final int MAX_CHAT_HISTORY = 500;
    public static final int MAX_NOTICE_HISTORY = 100;
    public static final int MAX_POLL_HISTORY = 200;
    public static final int MAX_ROOMS = 100;
    public static final int IO_BUFFER_SIZE = 8192;
    public static final long MAX_UPLOAD_BYTES = 1024L * 1024L * 1024L;        // 1 GB per file
    public static final long DEFAULT_USER_QUOTA_BYTES = 2048L * 1024L * 1024L; // 2 GB per user
    public static final long DEFAULT_HUB_QUOTA_BYTES = 20L * 1024L * 1024L * 1024L; // 20 GB for the whole hub
    public static final int DEFAULT_FILE_TTL_HOURS = 168;                     // 7 days
    public static final long SESSION_TTL_MS = 12L * 60L * 60L * 1000L;        // 12 hours
    public static final long MESSAGE_EDIT_WINDOW_MS = 15L * 60L * 1000L;      // 15 minutes

    public static final String DEFAULT_DATA_DIR = "data";
    public static final String DEFAULT_KEYS_DIR = "keys";
    public static final String SHARED_FILES_SUBDIR = "shared_files";
    public static final String CONFIG_FILE = "lanlink.properties";

    public static final Set<String> ALLOWED_EXTENSIONS = new HashSet<String>(Arrays.asList(
            ".pdf", ".txt", ".md", ".csv", ".zip", ".tar", ".gz",
            ".png", ".jpg", ".jpeg", ".gif", ".webp",
            ".doc", ".docx", ".ppt", ".pptx", ".xls", ".xlsx",
            ".java", ".py", ".c", ".cpp", ".h", ".js", ".html", ".css", ".json",
            ".mp3", ".wav", ".mp4"
    ));

    private AppConstants() {
    }
}
