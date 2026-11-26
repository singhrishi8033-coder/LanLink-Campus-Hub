package com.lanlink.model;

import com.lanlink.util.JsonUtil;

/**
 * Group chat room with optional PIN hash for private student study groups.
 */
public class RoomInfo {
    private final String roomId;
    private final String title;
    private final String createdBy;
    private final String pinHash; // empty if public

    public RoomInfo(String roomId, String title, String createdBy, String pinHash) {
        this.roomId = roomId.toLowerCase().replaceAll("[^a-z0-9_-]", "");
        this.title = title.trim();
        this.createdBy = createdBy;
        this.pinHash = (pinHash == null) ? "" : pinHash;
    }

    public String getRoomId() { return roomId; }
    public String getTitle() { return title; }
    public String getCreatedBy() { return createdBy; }
    public String getPinHash() { return pinHash; }
    public boolean isPrivate() { return !pinHash.isEmpty(); }

    public String toPublicJson() {
        return "{"
                + "\"roomId\":\"" + JsonUtil.escape(roomId) + "\","
                + "\"title\":\"" + JsonUtil.escape(title) + "\","
                + "\"createdBy\":\"" + JsonUtil.escape(createdBy) + "\","
                + "\"isPrivate\":" + isPrivate()
                + "}";
    }

    public String toStorageLine() {
        return roomId + "|" + title.replace("|", "/") + "|" + createdBy.replace("|", "/") + "|" + pinHash;
    }
}
