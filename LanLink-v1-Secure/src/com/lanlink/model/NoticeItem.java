package com.lanlink.model;

import com.lanlink.util.JsonUtil;
import java.text.SimpleDateFormat;
import java.util.Date;

/**
 * Community Noticeboard announcement with priority and pin flag.
 */
public class NoticeItem {
    private final long id;
    private final String senderRoll;
    private final String senderName;
    private final String title;
    private final String content;
    private final String priority;
    private final boolean pinned;
    private final long timestamp;

    public NoticeItem(long id, String senderRoll, String senderName, String title,
                      String content, String priority, boolean pinned, long timestamp) {
        this.id = id;
        this.senderRoll = senderRoll;
        this.senderName = senderName;
        this.title = title.trim();
        this.content = content.trim();
        this.priority = priority;
        this.pinned = pinned;
        this.timestamp = timestamp;
    }

    public long getId() { return id; }
    public boolean isPinned() { return pinned; }
    public long getTimestamp() { return timestamp; }

    public String toJson() {
        String time = new SimpleDateFormat("dd MMM HH:mm").format(new Date(timestamp));
        return "{"
                + "\"id\":" + id + ","
                + "\"senderRoll\":\"" + JsonUtil.escape(senderRoll) + "\","
                + "\"senderName\":\"" + JsonUtil.escape(senderName) + "\","
                + "\"title\":\"" + JsonUtil.escape(title) + "\","
                + "\"content\":\"" + JsonUtil.escape(content) + "\","
                + "\"priority\":\"" + JsonUtil.escape(priority) + "\","
                + "\"pinned\":" + pinned + ","
                + "\"time\":\"" + JsonUtil.escape(time) + "\""
                + "}";
    }

    public String toStorageLine() {
        return id + "|" + timestamp + "|" + safe(senderRoll) + "|" + safe(senderName) + "|"
                + safe(priority) + "|" + pinned + "|" + safe(title) + "|" + safe(content);
    }

    private static String safe(String s) {
        if (s == null) return "";
        return s.replace("|", "/").replace("\r", " ").replace("\n", " ");
    }
}
