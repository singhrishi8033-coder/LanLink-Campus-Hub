package com.lanlink.model;

import com.lanlink.util.JsonUtil;

/**
 * Shared file metadata including uploader roll number, SHA-256 hash, and expiry timestamp.
 */
public class SharedFileItem {
    private final String fileName;
    private final long sizeBytes;
    private final String uploaderRoll;
    private final String uploaderName;
    private final String sha256;
    private final long uploadedAt;
    private final long expiresAt;

    public SharedFileItem(String fileName, long sizeBytes, String uploaderRoll, String uploaderName,
                          String sha256, long uploadedAt, long expiresAt) {
        this.fileName = fileName;
        this.sizeBytes = sizeBytes;
        this.uploaderRoll = uploaderRoll;
        this.uploaderName = uploaderName;
        this.sha256 = sha256;
        this.uploadedAt = uploadedAt;
        this.expiresAt = expiresAt;
    }

    public String getFileName() { return fileName; }
    public long getSizeBytes() { return sizeBytes; }
    public String getUploaderRoll() { return uploaderRoll; }
    public String getUploaderName() { return uploaderName; }
    public String getSha256() { return sha256; }
    public long getUploadedAt() { return uploadedAt; }
    public long getExpiresAt() { return expiresAt; }

    public String getHumanSize() {
        if (sizeBytes < 1024L) return sizeBytes + " B";
        if (sizeBytes < 1024L * 1024L) return String.format("%.1f KB", sizeBytes / 1024.0);
        if (sizeBytes < 1024L * 1024L * 1024L) return String.format("%.2f MB", sizeBytes / (1024.0 * 1024.0));
        return String.format("%.2f GB", sizeBytes / (1024.0 * 1024.0 * 1024.0));
    }

    public String toJson() {
        long hoursLeft = Math.max(0L, (expiresAt - System.currentTimeMillis()) / (3600L * 1000L));
        return "{"
                + "\"name\":\"" + JsonUtil.escape(fileName) + "\","
                + "\"sizeBytes\":" + sizeBytes + ","
                + "\"sizeFormatted\":\"" + JsonUtil.escape(getHumanSize()) + "\","
                + "\"uploaderRoll\":\"" + JsonUtil.escape(uploaderRoll) + "\","
                + "\"uploaderName\":\"" + JsonUtil.escape(uploaderName) + "\","
                + "\"sha256Short\":\"" + JsonUtil.escape(sha256.length() > 12 ? sha256.substring(0, 12) : sha256) + "\","
                + "\"hoursLeft\":" + hoursLeft
                + "}";
    }
}
