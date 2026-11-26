package com.lanlink.service;

import com.lanlink.model.ChatMessage;
import com.lanlink.model.NoticeItem;
import com.lanlink.model.RoomInfo;
import com.lanlink.model.UserAccount;
import com.lanlink.security.AuditService;
import com.lanlink.security.SecurityUtil;
import com.lanlink.util.AtomicFiles;
import com.lanlink.util.JsonUtil;

import java.io.File;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;

import static com.lanlink.util.AppConstants.MAX_CHAT_HISTORY;
import static com.lanlink.util.AppConstants.MAX_NOTICE_HISTORY;
import static com.lanlink.util.AppConstants.MAX_ROOMS;
import static com.lanlink.util.AppConstants.MESSAGE_EDIT_WINDOW_MS;

/**
 * Rooms (public and PIN-protected), disappearing messages, search, reactions, edits, notices.
 *
 * v1.1: PIN brute force is limited per user AND per room (so many throw-away accounts cannot grind a PIN),
 * all persistence is crash-safe (atomic replace), edits/mentions/unread counters were added, and change
 * events are scoped so clients only refresh what changed.
 */
public class HubDataService {
    public static final int MAX_PIN_ATTEMPTS = 5;
    public static final long PIN_LOCKOUT_MS = 3L * 60L * 1000L;       // per user+room
    public static final int ROOM_WIDE_ATTEMPTS = 20;                  // across ALL users
    public static final long ROOM_WIDE_WINDOW_MS = 10L * 60L * 1000L;
    public static final long ROOM_WIDE_LOCKOUT_MS = 10L * 60L * 1000L;

    private final AtomicLong idGen = new AtomicLong(1000L);
    private final File roomsFile;
    private final File chatFile;
    private final File noticeFile;
    private final EventBroadcaster broadcaster;
    private final AuditService audit;

    private final Map<String, RoomInfo> rooms = new LinkedHashMap<String, RoomInfo>();
    private final Map<String, Set<String>> roomMembers = new LinkedHashMap<String, Set<String>>();
    private final Map<String, Integer> pinFailures = new HashMap<String, Integer>();
    private final Map<String, Long> pinLockoutUntil = new HashMap<String, Long>();
    private final Map<String, Deque<Long>> roomWideFailures = new HashMap<String, Deque<Long>>();
    private final Map<String, Long> roomWideLockUntil = new HashMap<String, Long>();
    private final List<ChatMessage> messages = new ArrayList<ChatMessage>();
    private final List<NoticeItem> notices = new ArrayList<NoticeItem>();

    public HubDataService(File dataDir, EventBroadcaster broadcaster, AuditService audit) {
        if (!dataDir.exists()) dataDir.mkdirs();
        this.roomsFile = new File(dataDir, "rooms.db");
        this.chatFile = new File(dataDir, "chat_v1.log");
        this.noticeFile = new File(dataDir, "notices_v1.log");
        this.broadcaster = broadcaster;
        this.audit = audit;

        seedDefaultRooms();
        loadRooms();
        loadChats();
        loadNotices();
        startTtlReaperThread();
    }

    private void seedDefaultRooms() {
        rooms.put("general", new RoomInfo("general", "General Campus", "ADMIN01", ""));
        rooms.put("study", new RoomInfo("study", "Study & Labs", "ADMIN01", ""));
        rooms.put("help", new RoomInfo("help", "Tech Helpdesk", "ADMIN01", ""));
    }

    private void startTtlReaperThread() {
        Thread reaper = new Thread(new Runnable() {
            @Override
            public void run() {
                while (true) {
                    try {
                        Thread.sleep(5000L);
                        purgeExpiredMessages();
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                }
            }
        }, "LanLink-TTL-MessageReaper");
        reaper.setDaemon(true);
        reaper.start();
    }

    public synchronized int purgeExpiredMessages() {
        long now = System.currentTimeMillis();
        int removed = 0;
        Set<String> touched = new HashSet<String>();
        for (int i = messages.size() - 1; i >= 0; i--) {
            if (messages.get(i).isExpired(now)) {
                touched.add(messages.get(i).getRoomId());
                messages.remove(i);
                removed++;
            }
        }
        if (removed > 0) {
            saveChats();
            for (String r : touched) broadcaster.bump("messages:" + r);
        }
        return removed;
    }

    public synchronized List<RoomInfo> listRooms() {
        return new ArrayList<RoomInfo>(rooms.values());
    }

    /**
     * Rooms as JSON. For rooms the user can open it adds lastId, unread and mentions, computed from the
     * per-room "last seen message id" the client reports. Private rooms the user hasn't unlocked reveal nothing.
     */
    public synchronized String roomsJson(UserAccount user, Map<String, Long> seen) {
        List<String> out = new ArrayList<String>();
        for (RoomInfo r : rooms.values()) {
            String base = r.toPublicJson();
            base = base.substring(0, base.length() - 1);
            boolean access = hasRoomAccess(user, r.getRoomId());
            long lastId = 0L;
            int unread = 0, mentions = 0;
            if (access) {
                Long seenId = seen == null ? null : seen.get(r.getRoomId());
                long since = seenId == null ? -1L : seenId;
                for (ChatMessage m : messages) {
                    if (!r.getRoomId().equals(m.getRoomId())) continue;
                    lastId = Math.max(lastId, m.getId());
                    if (since >= 0 && m.getId() > since && !m.isDeleted()
                            && !m.getSenderRoll().equals(user.getRollNumber())) {
                        unread++;
                        if (mentionsUser(m.getContent(), user)) mentions++;
                    }
                }
            }
            out.add(base + ",\"hasAccess\":" + access + ",\"lastId\":" + lastId
                    + ",\"unread\":" + unread + ",\"mentions\":" + mentions + "}");
        }
        return JsonUtil.array(out);
    }

    static boolean mentionsUser(String content, UserAccount user) {
        if (content == null || content.indexOf('@') < 0) return false;
        String c = content.toLowerCase();
        String tag = "@" + user.getRollNumber().toLowerCase();
        int i = c.indexOf(tag);
        while (i >= 0) {
            int end = i + tag.length();
            if (end >= c.length() || !Character.isLetterOrDigit(c.charAt(end))) return true;
            i = c.indexOf(tag, i + 1);
        }
        String first = user.getDisplayName().toLowerCase().split(" ")[0];
        String nameTag = "@" + first;
        i = c.indexOf(nameTag);
        while (i >= 0 && first.length() >= 3) {
            int end = i + nameTag.length();
            if (end >= c.length() || !Character.isLetterOrDigit(c.charAt(end))) return true;
            i = c.indexOf(nameTag, i + 1);
        }
        return false;
    }

    public synchronized RoomInfo createRoom(UserAccount actor, String rawId, String title, String pin, String ip) {
        if (actor.isMuted()) throw new SecurityException("Your account is muted.");
        String cleanId = (rawId == null ? "" : rawId.toLowerCase().replaceAll("[^a-z0-9_-]", ""));
        if (cleanId.length() < 2 || cleanId.length() > 24) {
            throw new IllegalArgumentException("Room ID must be 2-24 letters/numbers.");
        }
        if (rooms.containsKey(cleanId)) {
            throw new IllegalArgumentException("Room already exists: #" + cleanId);
        }
        if (rooms.size() >= MAX_ROOMS) {
            throw new IllegalArgumentException("The hub has reached its room limit (" + MAX_ROOMS + ").");
        }
        String cleanTitle = (title == null || title.trim().isEmpty()) ? cleanId : title.trim();
        if (cleanTitle.length() > 40) cleanTitle = cleanTitle.substring(0, 40);
        String p = pin == null ? "" : pin.trim();
        if (!p.isEmpty() && (p.length() < 4 || p.length() > 12)) {
            throw new IllegalArgumentException("Room PIN must be 4-12 characters.");
        }
        String pinHash = p.isEmpty() ? "" : SecurityUtil.hashPassword(p);
        RoomInfo r = new RoomInfo(cleanId, cleanTitle, actor.getRollNumber(), pinHash);
        rooms.put(cleanId, r);
        grantRoomAccess(cleanId, actor.getRollNumber());
        saveRooms();
        audit.log(actor.getRollNumber(), actor.getRole(), ip, "CREATE_ROOM",
                "#" + cleanId + (r.isPrivate() ? " (PIN-protected)" : " (public)"));
        broadcaster.bump("rooms");
        return r;
    }

    public synchronized void unlockRoom(UserAccount actor, String rawRoomId, String pin, String ip) {
        String roomId = rawRoomId == null ? "" : rawRoomId.trim().toLowerCase();
        RoomInfo room = rooms.get(roomId);
        if (room == null) throw new IllegalArgumentException("Room not found.");
        if (!room.isPrivate()) return;

        String lockKey = actor.getRollNumber() + ":" + roomId;
        long now = System.currentTimeMillis();

        Long roomLock = roomWideLockUntil.get(roomId);
        if (roomLock != null && now < roomLock) {
            throw new SecurityException("This room is locked after too many wrong PIN guesses. Locked for "
                    + Math.max(1L, (roomLock - now) / 1000L) + "s.");
        }
        Long until = pinLockoutUntil.get(lockKey);
        if (until != null && now < until) {
            long secs = Math.max(1L, (until - now) / 1000L);
            throw new SecurityException("Too many wrong PIN guesses. Locked for " + secs + "s.");
        } else if (until != null) {
            pinLockoutUntil.remove(lockKey);
            pinFailures.remove(lockKey);
        }

        if (!SecurityUtil.verifyPassword(pin == null ? "" : pin.trim(), room.getPinHash())) {
            int fails = pinFailures.getOrDefault(lockKey, 0) + 1;
            pinFailures.put(lockKey, fails);

            Deque<Long> wide = roomWideFailures.get(roomId);
            if (wide == null) { wide = new ArrayDeque<Long>(); roomWideFailures.put(roomId, wide); }
            wide.addLast(now);
            while (!wide.isEmpty() && now - wide.peekFirst() > ROOM_WIDE_WINDOW_MS) wide.pollFirst();
            if (wide.size() >= ROOM_WIDE_ATTEMPTS) {
                roomWideLockUntil.put(roomId, now + ROOM_WIDE_LOCKOUT_MS);
                wide.clear();
                audit.log(actor.getRollNumber(), actor.getRole(), ip, "ROOM_PIN_ROOMLOCK",
                        "#" + roomId + " locked for 10 min (distributed guessing suspected)");
            }
            if (fails >= MAX_PIN_ATTEMPTS) {
                pinLockoutUntil.put(lockKey, now + PIN_LOCKOUT_MS);
                audit.log(actor.getRollNumber(), actor.getRole(), ip, "ROOM_PIN_LOCKED", "#" + roomId);
                throw new SecurityException("Too many wrong PIN guesses. Locked for 3 minutes.");
            }
            audit.log(actor.getRollNumber(), actor.getRole(), ip, "ROOM_PIN_FAIL",
                    "#" + roomId + " (" + fails + "/" + MAX_PIN_ATTEMPTS + ")");
            throw new SecurityException("Incorrect room PIN (" + fails + "/" + MAX_PIN_ATTEMPTS + ").");
        }
        pinFailures.remove(lockKey);
        pinLockoutUntil.remove(lockKey);
        grantRoomAccess(roomId, actor.getRollNumber());
        audit.log(actor.getRollNumber(), actor.getRole(), ip, "ROOM_UNLOCK", "#" + roomId);
        broadcaster.bump("rooms");
    }

    public synchronized boolean hasRoomAccess(UserAccount user, String roomId) {
        RoomInfo room = rooms.get(roomId);
        if (room == null) return false;
        if (!room.isPrivate() || user.isModeratorOrAdmin()) return true;
        Set<String> allowed = roomMembers.get(roomId);
        return allowed != null && allowed.contains(user.getRollNumber());
    }

    private void grantRoomAccess(String roomId, String roll) {
        Set<String> set = roomMembers.get(roomId);
        if (set == null) {
            set = new HashSet<String>();
            roomMembers.put(roomId, set);
        }
        set.add(roll);
    }

    public synchronized ChatMessage postMessage(UserAccount actor, String roomId, String content,
                                                String replyTo, String ip) {
        return postMessage(actor, roomId, content, replyTo, 0L, ip);
    }

    public synchronized ChatMessage postMessage(UserAccount actor, String roomId, String content,
                                                String replyTo, long ttlSeconds, String ip) {
        if (actor.isMuted()) throw new SecurityException("You are muted by a moderator.");
        String rId = (roomId == null || roomId.trim().isEmpty()) ? "general" : roomId.trim().toLowerCase();
        if (!hasRoomAccess(actor, rId)) throw new SecurityException("Room PIN required for #" + rId);
        if (content == null || content.trim().isEmpty()) throw new IllegalArgumentException("Message cannot be empty.");
        String trimmed = content.trim();
        if (trimmed.length() > 1000) trimmed = trimmed.substring(0, 1000);
        String quote = cleanQuote(replyTo);

        long now = System.currentTimeMillis();
        long expiresAt = (ttlSeconds > 0L) ? (now + ttlSeconds * 1000L) : 0L;

        ChatMessage msg = new ChatMessage(
                idGen.incrementAndGet(), rId, actor.getRollNumber(), actor.getDisplayName(),
                actor.getRole(), trimmed, quote, now, expiresAt, false);
        messages.add(msg);
        if (messages.size() > MAX_CHAT_HISTORY) messages.remove(0);
        saveChats();
        broadcaster.bump("messages:" + rId);
        return msg;
    }

    /** Quoted-reply text is client supplied: cap its length and strip control characters. */
    private static String cleanQuote(String q) {
        if (q == null) return "";
        String s = q.replaceAll("[\\p{Cntrl}]", " ").trim();
        return s.length() > 120 ? s.substring(0, 120) : s;
    }

    /** Authors may edit their own message for 15 minutes. */
    public synchronized ChatMessage editMessage(UserAccount actor, long messageId, String newContent, String ip) {
        if (actor.isMuted()) throw new SecurityException("You are muted by a moderator.");
        if (newContent == null || newContent.trim().isEmpty()) throw new IllegalArgumentException("Message cannot be empty.");
        String trimmed = newContent.trim();
        if (trimmed.length() > 1000) trimmed = trimmed.substring(0, 1000);
        for (ChatMessage m : messages) {
            if (m.getId() != messageId) continue;
            if (m.isDeleted()) throw new IllegalArgumentException("Message was removed.");
            if (!m.getSenderRoll().equals(actor.getRollNumber())) {
                throw new SecurityException("You can only edit your own messages.");
            }
            long now = System.currentTimeMillis();
            if (now - m.getTimestamp() > MESSAGE_EDIT_WINDOW_MS) {
                throw new IllegalArgumentException("Messages can only be edited for 15 minutes after sending.");
            }
            m.edit(trimmed, now);
            saveChats();
            audit.log(actor.getRollNumber(), actor.getRole(), ip, "EDIT_MSG", "id=" + messageId);
            broadcaster.bump("messages:" + m.getRoomId());
            return m;
        }
        throw new IllegalArgumentException("Message not found.");
    }

    public synchronized void reactToMessage(UserAccount actor, long messageId, String emoji) {
        if (actor.isMuted()) throw new SecurityException("You are muted.");
        for (ChatMessage m : messages) {
            if (m.getId() == messageId && !m.isDeleted()) {
                if (!hasRoomAccess(actor, m.getRoomId())) throw new SecurityException("No access to room.");
                m.toggleReaction(emoji, actor.getRollNumber());
                broadcaster.bump("messages:" + m.getRoomId());
                return;
            }
        }
        throw new IllegalArgumentException("Message not found.");
    }

    public synchronized List<ChatMessage> searchMessages(UserAccount user, String roomId, String keyword) {
        String rId = (roomId == null || roomId.trim().isEmpty()) ? "general" : roomId.trim().toLowerCase();
        if (!hasRoomAccess(user, rId)) throw new SecurityException("PIN_REQUIRED");
        purgeExpiredMessages();
        String q = (keyword == null) ? "" : keyword.trim().toLowerCase();
        List<ChatMessage> out = new ArrayList<ChatMessage>();
        for (ChatMessage m : messages) {
            if (rId.equals(m.getRoomId()) && !m.isDeleted()
                    && (q.isEmpty() || m.getContent().toLowerCase().contains(q)
                        || m.getSenderName().toLowerCase().contains(q))) {
                out.add(m);
            }
        }
        return out;
    }

    public synchronized void deleteMessage(UserAccount actor, long messageId, String ip) {
        for (ChatMessage m : messages) {
            if (m.getId() == messageId) {
                boolean isOwner = m.getSenderRoll().equals(actor.getRollNumber());
                if (!isOwner && !actor.isModeratorOrAdmin()) {
                    throw new SecurityException("Only moderators or the message author can delete this message.");
                }
                m.setDeleted(true);
                saveChats();
                audit.log(actor.getRollNumber(), actor.getRole(), ip, "DELETE_MSG", "id=" + messageId);
                broadcaster.bump("messages:" + m.getRoomId());
                return;
            }
        }
        throw new IllegalArgumentException("Message not found.");
    }

    public synchronized List<ChatMessage> getMessages(UserAccount user, String roomId) {
        String rId = (roomId == null || roomId.trim().isEmpty()) ? "general" : roomId.trim().toLowerCase();
        if (!hasRoomAccess(user, rId)) throw new SecurityException("PIN_REQUIRED");
        purgeExpiredMessages();
        List<ChatMessage> out = new ArrayList<ChatMessage>();
        for (ChatMessage m : messages) {
            if (rId.equals(m.getRoomId())) out.add(m);
        }
        return out;
    }

    public synchronized NoticeItem postNotice(UserAccount actor, String title, String content,
                                              String priority, String ip) {
        if (actor.isMuted()) throw new SecurityException("You are muted by a moderator.");
        if (title == null || title.trim().isEmpty() || content == null || content.trim().isEmpty()) {
            throw new IllegalArgumentException("Title and details are required.");
        }
        String p = (priority == null) ? "NORMAL" : priority.trim().toUpperCase();
        if (!"URGENT".equals(p) && !"IMPORTANT".equals(p)) p = "NORMAL";
        boolean pinned = "URGENT".equals(p) && actor.isModeratorOrAdmin();
        String t = title.trim();
        String c = content.trim();
        if (t.length() > 80) t = t.substring(0, 80);
        if (c.length() > 1000) c = c.substring(0, 1000);
        NoticeItem item = new NoticeItem(idGen.incrementAndGet(), actor.getRollNumber(), actor.getDisplayName(),
                t, c, p, pinned, System.currentTimeMillis());
        notices.add(item);
        if (notices.size() > MAX_NOTICE_HISTORY) notices.remove(0);
        saveNotices();
        audit.log(actor.getRollNumber(), actor.getRole(), ip, "POST_NOTICE", "[" + p + "] " + t);
        broadcaster.bump("notices");
        return item;
    }

    public synchronized List<NoticeItem> getNotices() {
        List<NoticeItem> copy = new ArrayList<NoticeItem>(notices);
        Collections.sort(copy, new Comparator<NoticeItem>() {
            @Override
            public int compare(NoticeItem a, NoticeItem b) {
                if (a.isPinned() != b.isPinned()) return a.isPinned() ? -1 : 1;
                return Long.compare(b.getTimestamp(), a.getTimestamp());
            }
        });
        return copy;
    }

    // ---------------------------------------------------------------- persistence

    private void loadRooms() {
        for (String line : AtomicFiles.readLines(roomsFile)) {
            String[] p = line.split("\\|", 4);
            if (p.length == 4) rooms.put(p[0], new RoomInfo(p[0], p[1], p[2], p[3]));
        }
    }

    private void saveRooms() {
        List<String> lines = new ArrayList<String>();
        for (RoomInfo r : rooms.values()) lines.add(r.toStorageLine());
        AtomicFiles.writeLinesOrWarn(roomsFile, lines);
    }

    private void loadChats() {
        long now = System.currentTimeMillis();
        for (String line : AtomicFiles.readLines(chatFile)) {
            try {
                String[] p = line.split("\\|", 11);
                if (p.length >= 10) {
                    long id = Long.parseLong(p[0]);
                    long ts = Long.parseLong(p[1]);
                    long exp = Long.parseLong(p[7]);
                    idGen.updateAndGet(cur -> Math.max(cur, id));
                    ChatMessage m = new ChatMessage(id, p[2], p[3], p[4], p[5], p[9], p[8], ts, exp, Boolean.parseBoolean(p[6]));
                    if (p.length == 11 && !p[10].isEmpty()) m.setEditedAt(Long.parseLong(p[10]));
                    if (!m.isExpired(now)) messages.add(m);
                }
            } catch (NumberFormatException ignored) { /* skip a damaged line, keep the rest */ }
        }
    }

    private void saveChats() {
        List<String> lines = new ArrayList<String>();
        for (ChatMessage m : messages) lines.add(m.toStorageLine());
        AtomicFiles.writeLinesOrWarn(chatFile, lines);
    }

    private void loadNotices() {
        for (String line : AtomicFiles.readLines(noticeFile)) {
            try {
                String[] p = line.split("\\|", 8);
                if (p.length == 8) {
                    long id = Long.parseLong(p[0]);
                    long ts = Long.parseLong(p[1]);
                    idGen.updateAndGet(cur -> Math.max(cur, id));
                    notices.add(new NoticeItem(id, p[2], p[3], p[6], p[7], p[4], Boolean.parseBoolean(p[5]), ts));
                }
            } catch (NumberFormatException ignored) { }
        }
    }

    private void saveNotices() {
        List<String> lines = new ArrayList<String>();
        for (NoticeItem n : notices) lines.add(n.toStorageLine());
        AtomicFiles.writeLinesOrWarn(noticeFile, lines);
    }
}
