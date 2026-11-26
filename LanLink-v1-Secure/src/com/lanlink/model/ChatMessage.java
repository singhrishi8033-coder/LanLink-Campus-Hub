package com.lanlink.model;

import com.lanlink.util.JsonUtil;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * ChatMessage supporting rooms, reply-to quoting, moderator soft-delete, author edits,
 * disappearing TTL (expiresAt), and per-user toggling emoji reactions.
 */
public class ChatMessage {
    private final long id;
    private final String roomId;
    private final String senderRoll;
    private final String senderName;
    private final String senderRole;
    private String content;
    private final String replyToSnippet;
    private final long timestamp;
    private final long expiresAt; // 0 = permanent
    private long editedAt;        // 0 = never edited
    private boolean deleted;
    private final Map<String, Set<String>> reactions = new LinkedHashMap<String, Set<String>>();

    public ChatMessage(long id, String roomId, String senderRoll, String senderName, String senderRole,
                       String content, String replyToSnippet, long timestamp, boolean deleted) {
        this(id, roomId, senderRoll, senderName, senderRole, content, replyToSnippet, timestamp, 0L, deleted);
    }

    public ChatMessage(long id, String roomId, String senderRoll, String senderName, String senderRole,
                       String content, String replyToSnippet, long timestamp, long expiresAt, boolean deleted) {
        this.id = id;
        this.roomId = roomId;
        this.senderRoll = senderRoll;
        this.senderName = senderName;
        this.senderRole = senderRole;
        this.content = content;
        this.replyToSnippet = (replyToSnippet == null) ? "" : replyToSnippet.trim();
        this.timestamp = timestamp;
        this.expiresAt = expiresAt;
        this.deleted = deleted;
    }

    public long getId() { return id; }
    public String getRoomId() { return roomId; }
    public String getSenderRoll() { return senderRoll; }
    public String getSenderName() { return senderName; }
    public synchronized String getContent() { return content; }
    public long getTimestamp() { return timestamp; }
    public long getExpiresAt() { return expiresAt; }
    public boolean isExpired(long nowMs) { return expiresAt > 0L && nowMs >= expiresAt; }
    public synchronized boolean isDeleted() { return deleted; }
    public synchronized void setDeleted(boolean deleted) { this.deleted = deleted; }
    public synchronized long getEditedAt() { return editedAt; }
    public synchronized void setEditedAt(long t) { this.editedAt = t; }

    public synchronized void edit(String newContent, long now) {
        this.content = newContent;
        this.editedAt = now;
    }

    /** Toggles this user's reaction. Returns true if the reaction is now set. */
    public synchronized boolean toggleReaction(String emoji, String roll) {
        if (emoji == null || emoji.trim().isEmpty() || roll == null) return false;
        String key = emoji.trim();
        if (key.length() > 8) key = key.substring(0, 8);
        Set<String> who = reactions.get(key);
        if (who == null) {
            who = new HashSet<String>();
            reactions.put(key, who);
        }
        boolean now;
        if (who.contains(roll)) { who.remove(roll); now = false; }
        else { who.add(roll); now = true; }
        if (who.isEmpty()) reactions.remove(key);
        return now;
    }

    public String getFormattedTime() {
        return new SimpleDateFormat("HH:mm").format(new Date(timestamp));
    }

    public synchronized String toJson() {
        long ttlLeftSec = (expiresAt > 0L) ? Math.max(0L, (expiresAt - System.currentTimeMillis()) / 1000L) : 0L;
        StringBuilder rJson = new StringBuilder("{");
        int i = 0;
        for (Map.Entry<String, Set<String>> e : reactions.entrySet()) {
            if (i++ > 0) rJson.append(",");
            rJson.append("\"").append(JsonUtil.escape(e.getKey())).append("\":").append(e.getValue().size());
        }
        rJson.append("}");
        return "{"
                + "\"id\":" + id + ","
                + "\"roomId\":\"" + JsonUtil.escape(roomId) + "\","
                + "\"senderRoll\":\"" + JsonUtil.escape(senderRoll) + "\","
                + "\"senderName\":\"" + JsonUtil.escape(senderName) + "\","
                + "\"senderRole\":\"" + JsonUtil.escape(senderRole) + "\","
                + "\"content\":\"" + JsonUtil.escape(deleted ? "[Message removed]" : content) + "\","
                + "\"replyTo\":\"" + JsonUtil.escape(deleted ? "" : replyToSnippet) + "\","
                + "\"timestamp\":" + timestamp + ","
                + "\"time\":\"" + JsonUtil.escape(getFormattedTime()) + "\","
                + "\"ttlLeftSec\":" + ttlLeftSec + ","
                + "\"deleted\":" + deleted + ","
                + "\"edited\":" + (editedAt > 0L) + ","
                + "\"reactions\":" + rJson.toString()
                + "}";
    }

    /** id|ts|room|roll|name|role|deleted|expires|replyTo|content|editedAt  (v1.0 lines stop after content). */
    public synchronized String toStorageLine() {
        return id + "|" + timestamp + "|" + safe(roomId) + "|" + safe(senderRoll) + "|"
                + safe(senderName) + "|" + safe(senderRole) + "|" + deleted + "|"
                + expiresAt + "|" + safe(replyToSnippet) + "|" + safe(content) + "|" + editedAt;
    }

    private static String safe(String s) {
        if (s == null) return "";
        return s.replace("|", "/").replace("\r", " ").replace("\n", " ");
    }

    @SuppressWarnings("unused")
    private static void unusedIterator(Iterator<?> it) { }
}
