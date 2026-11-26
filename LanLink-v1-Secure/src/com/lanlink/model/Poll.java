package com.lanlink.model;

import com.lanlink.util.JsonUtil;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** A room poll / quick RSVP: 2-6 options, one changeable vote per member, closable. */
public class Poll {
    private final long id;
    private final String roomId;
    private final String creatorRoll;
    private final String creatorName;
    private final long createdAt;
    private final String question;
    private final List<String> options;
    private final Map<String, Integer> votes = new LinkedHashMap<String, Integer>(); // roll -> option index
    private boolean closed;

    public Poll(long id, String roomId, String creatorRoll, String creatorName, long createdAt,
                String question, List<String> options, boolean closed) {
        this.id = id;
        this.roomId = roomId;
        this.creatorRoll = creatorRoll;
        this.creatorName = creatorName;
        this.createdAt = createdAt;
        this.question = question;
        this.options = new ArrayList<String>(options);
        this.closed = closed;
    }

    public long getId() { return id; }
    public String getRoomId() { return roomId; }
    public String getCreatorRoll() { return creatorRoll; }
    public synchronized boolean isClosed() { return closed; }
    public synchronized void close() { this.closed = true; }
    public int optionCount() { return options.size(); }

    public synchronized void vote(String roll, int option) {
        if (closed) throw new IllegalArgumentException("This poll is closed.");
        if (option < 0 || option >= options.size()) throw new IllegalArgumentException("Invalid option.");
        votes.put(roll, option);
    }

    public synchronized String toJson(String viewerRoll) {
        int[] counts = new int[options.size()];
        for (Integer v : votes.values()) if (v >= 0 && v < counts.length) counts[v]++;
        StringBuilder opts = new StringBuilder("[");
        StringBuilder cnts = new StringBuilder("[");
        for (int i = 0; i < options.size(); i++) {
            if (i > 0) { opts.append(","); cnts.append(","); }
            opts.append(JsonUtil.str(options.get(i)));
            cnts.append(counts[i]);
        }
        opts.append("]");
        cnts.append("]");
        Integer mine = votes.get(viewerRoll);
        return "{"
                + "\"id\":" + id + ","
                + "\"roomId\":" + JsonUtil.str(roomId) + ","
                + "\"question\":" + JsonUtil.str(question) + ","
                + "\"options\":" + opts + ","
                + "\"counts\":" + cnts + ","
                + "\"total\":" + votes.size() + ","
                + "\"myVote\":" + (mine == null ? -1 : mine) + ","
                + "\"closed\":" + closed + ","
                + "\"creatorRoll\":" + JsonUtil.str(creatorRoll) + ","
                + "\"creatorName\":" + JsonUtil.str(creatorName) + ","
                + "\"time\":" + JsonUtil.str(new SimpleDateFormat("dd MMM HH:mm").format(new Date(createdAt)))
                + "}";
    }

    /** id|room|roll|name|createdAt|closed|question|opt1\topt2|roll:idx,roll:idx */
    public synchronized String toStorageLine() {
        StringBuilder o = new StringBuilder();
        for (int i = 0; i < options.size(); i++) { if (i > 0) o.append('\t'); o.append(options.get(i)); }
        StringBuilder v = new StringBuilder();
        for (Map.Entry<String, Integer> e : votes.entrySet()) {
            if (v.length() > 0) v.append(',');
            v.append(e.getKey()).append(':').append(e.getValue());
        }
        return id + "|" + clean(roomId) + "|" + clean(creatorRoll) + "|" + clean(creatorName) + "|"
                + createdAt + "|" + closed + "|" + clean(question) + "|" + o + "|" + v;
    }

    public static Poll fromStorageLine(String line) {
        String[] p = line.split("\\|", 9);
        if (p.length < 8) return null;
        try {
            List<String> opts = new ArrayList<String>();
            for (String s : p[7].split("\t")) if (!s.isEmpty()) opts.add(s);
            Poll poll = new Poll(Long.parseLong(p[0]), p[1], p[2], p[3], Long.parseLong(p[4]),
                    p[6], opts, Boolean.parseBoolean(p[5]));
            if (p.length == 9 && !p[8].isEmpty()) {
                for (String pair : p[8].split(",")) {
                    int c = pair.lastIndexOf(':');
                    if (c > 0) poll.votes.put(pair.substring(0, c), Integer.parseInt(pair.substring(c + 1)));
                }
            }
            return opts.size() >= 2 ? poll : null;
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static String clean(String s) {
        return s == null ? "" : s.replace("|", "/").replace("\r", " ").replace("\n", " ").replace("\t", " ");
    }
}
