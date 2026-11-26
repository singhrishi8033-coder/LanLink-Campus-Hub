package com.lanlink.service;

import com.lanlink.model.Poll;
import com.lanlink.model.UserAccount;
import com.lanlink.security.AuditService;
import com.lanlink.util.AtomicFiles;
import com.lanlink.util.JsonUtil;

import java.io.File;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

import static com.lanlink.util.AppConstants.MAX_POLL_HISTORY;

/** Room polls and quick RSVPs. Access follows room access (private rooms stay private). */
public class PollService {
    private final File pollFile;
    private final HubDataService hub;
    private final EventBroadcaster broadcaster;
    private final AuditService audit;
    private final AtomicLong idGen = new AtomicLong(0L);
    private final List<Poll> polls = new ArrayList<Poll>();

    public PollService(File dataDir, HubDataService hub, EventBroadcaster broadcaster, AuditService audit) {
        if (!dataDir.exists()) dataDir.mkdirs();
        this.pollFile = new File(dataDir, "polls_v1.db");
        this.hub = hub;
        this.broadcaster = broadcaster;
        this.audit = audit;
        for (String line : AtomicFiles.readLines(pollFile)) {
            Poll p = Poll.fromStorageLine(line);
            if (p != null) {
                polls.add(p);
                idGen.updateAndGet(cur -> Math.max(cur, p.getId()));
            }
        }
    }

    /** options: newline separated, 2-6 entries. */
    public synchronized Poll create(UserAccount actor, String roomId, String question, String optionsRaw, String ip) {
        if (actor.isMuted()) throw new SecurityException("You are muted by a moderator.");
        String rId = roomId == null || roomId.trim().isEmpty() ? "general" : roomId.trim().toLowerCase();
        if (!hub.hasRoomAccess(actor, rId)) throw new SecurityException("PIN_REQUIRED");
        String q = question == null ? "" : question.trim().replaceAll("[\\p{Cntrl}]", " ");
        if (q.length() < 3 || q.length() > 140) throw new IllegalArgumentException("Question must be 3-140 characters.");
        List<String> opts = new ArrayList<String>();
        if (optionsRaw != null) {
            for (String o : optionsRaw.split("\\r?\\n")) {
                String t = o.trim().replaceAll("[\\p{Cntrl}]", " ");
                if (t.isEmpty()) continue;
                if (t.length() > 60) t = t.substring(0, 60);
                if (!opts.contains(t)) opts.add(t);
            }
        }
        if (opts.size() < 2 || opts.size() > 6) throw new IllegalArgumentException("Provide 2 to 6 different options.");

        Poll poll = new Poll(idGen.incrementAndGet(), rId, actor.getRollNumber(), actor.getDisplayName(),
                System.currentTimeMillis(), q, opts, false);
        polls.add(poll);
        while (polls.size() > MAX_POLL_HISTORY) polls.remove(0);
        save();
        audit.log(actor.getRollNumber(), actor.getRole(), ip, "POLL_CREATE", "#" + rId + " " + q);
        broadcaster.bump("polls:" + rId);
        return poll;
    }

    public synchronized void vote(UserAccount actor, long pollId, int option, String ip) {
        if (actor.isMuted()) throw new SecurityException("You are muted by a moderator.");
        Poll p = find(pollId);
        if (!hub.hasRoomAccess(actor, p.getRoomId())) throw new SecurityException("PIN_REQUIRED");
        p.vote(actor.getRollNumber(), option);
        save();
        broadcaster.bump("polls:" + p.getRoomId());
    }

    public synchronized void close(UserAccount actor, long pollId, String ip) {
        Poll p = find(pollId);
        if (!p.getCreatorRoll().equals(actor.getRollNumber()) && !actor.isModeratorOrAdmin()) {
            throw new SecurityException("Only the poll creator or a moderator can close it.");
        }
        p.close();
        save();
        audit.log(actor.getRollNumber(), actor.getRole(), ip, "POLL_CLOSE", "id=" + pollId);
        broadcaster.bump("polls:" + p.getRoomId());
    }

    public synchronized String listJson(UserAccount viewer, String roomId) {
        String rId = roomId == null || roomId.trim().isEmpty() ? "general" : roomId.trim().toLowerCase();
        if (!hub.hasRoomAccess(viewer, rId)) throw new SecurityException("PIN_REQUIRED");
        List<String> out = new ArrayList<String>();
        for (int i = polls.size() - 1; i >= 0; i--) {
            Poll p = polls.get(i);
            if (p.getRoomId().equals(rId)) out.add(p.toJson(viewer.getRollNumber()));
        }
        return JsonUtil.array(out);
    }

    private Poll find(long id) {
        for (Poll p : polls) if (p.getId() == id) return p;
        throw new IllegalArgumentException("Poll not found.");
    }

    private void save() {
        List<String> lines = new ArrayList<String>();
        for (Poll p : polls) lines.add(p.toStorageLine());
        AtomicFiles.writeLinesOrWarn(pollFile, lines);
    }
}
