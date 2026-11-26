package com.lanlink.util;

public final class MimeTypeResolver {
    private static final String[][] MIME_TABLE = {
        { ".html", "text/html; charset=UTF-8" },
        { ".css",  "text/css; charset=UTF-8" },
        { ".js",   "application/javascript; charset=UTF-8" },
        { ".json", "application/json; charset=UTF-8" },
        { ".txt",  "text/plain; charset=UTF-8" },
        { ".md",   "text/markdown; charset=UTF-8" },
        { ".csv",  "text/csv; charset=UTF-8" },
        { ".png",  "image/png" },
        { ".jpg",  "image/jpeg" },
        { ".jpeg", "image/jpeg" },
        { ".gif",  "image/gif" },
        { ".webp", "image/webp" },
        { ".svg",  "image/svg+xml" },
        { ".pdf",  "application/pdf" },
        { ".zip",  "application/zip" },
        { ".mp3",  "audio/mpeg" },
        { ".mp4",  "video/mp4" }
    };

    private MimeTypeResolver() {}

    public static String resolve(String name) {
        if (name == null) return "application/octet-stream";
        String lower = name.toLowerCase();
        for (String[] row : MIME_TABLE) {
            if (lower.endsWith(row[0])) return row[1];
        }
        return "application/octet-stream";
    }
}
