package com.lanlink.security;

import com.lanlink.util.AtomicFiles;
import com.lanlink.util.JsonUtil;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.io.FileWriter;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.LinkedList;
import java.util.List;

/**
 * Tamper-evident audit log (v1.1: keyed).
 *
 * Each line is   hash | prevHash | timestamp | actor | role | ip | action | detail
 * where hash = HMAC-SHA256(auditKey, prevHash | body). Because the key lives outside the data
 * directory, someone who can only edit audit.log cannot recompute a valid chain. A signed
 * anchor file (audit.head = count | headHash | HMAC) additionally detects truncation of the tail,
 * which a plain hash chain can never detect.
 *
 * Logs written by v1.0 (unkeyed SHA-256 chain) are verified once, archived as
 * audit.legacy-*.log, and a new keyed chain starts with a CHAIN_START entry recording the old head.
 */
public class AuditService {
    public static final String GENESIS_HASH =
            "0000000000000000000000000000000000000000000000000000000000000000";
    private static final int RECENT_LIMIT = 200;

    public static class IntegrityReport {
        public final boolean valid;
        public final int entriesChecked;
        public final int tamperedLine;
        public final String headHash;
        public final String reason;

        public IntegrityReport(boolean valid, int entriesChecked, int tamperedLine, String headHash, String reason) {
            this.valid = valid;
            this.entriesChecked = entriesChecked;
            this.tamperedLine = tamperedLine;
            this.headHash = headHash;
            this.reason = reason;
        }

        public String toJson() {
            return "{"
                    + "\"valid\":" + valid + ","
                    + "\"entriesChecked\":" + entriesChecked + ","
                    + "\"tamperedLine\":" + tamperedLine + ","
                    + "\"headHash\":\"" + JsonUtil.escape(headHash) + "\","
                    + "\"reason\":\"" + JsonUtil.escape(reason) + "\""
                    + "}";
        }
    }

    private final File auditFile;
    private final File headFile;
    private final byte[] hmacKey;
    private final LinkedList<String> recentEntries = new LinkedList<String>();
    private String lastHash = GENESIS_HASH;
    private int entryCount = 0;

    /** Convenience constructor: key lives in dataDir/keys (tests). Production passes a separate keys dir. */
    public AuditService(File dataDir) {
        this(dataDir, new File(dataDir, "keys"));
    }

    public AuditService(File dataDir, File keysDir) {
        if (!dataDir.exists()) dataDir.mkdirs();
        this.auditFile = new File(dataDir, "audit.log");
        this.headFile = new File(dataDir, "audit.head");
        this.hmacKey = loadOrCreateKey(new File(keysDir, "audit.hmac.key"));
        initChain();
    }

    public synchronized void log(String actorId, String role, String ip, String action, String detail) {
        String ts = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss").format(new Date());
        String body = ts + "|" + safe(actorId) + "|" + safe(role) + "|"
                + safe(ip) + "|" + safe(action) + "|" + safe(detail);
        String entryHash = SecurityUtil.hmacSha256Hex(hmacKey, lastHash + "|" + body);
        String fullLine = entryHash + "|" + lastHash + "|" + body;

        try (FileWriter fw = new FileWriter(auditFile, true)) {
            fw.write(fullLine);
            fw.write(System.lineSeparator());
            fw.flush();
        } catch (IOException e) {
            System.err.println("[LanLink] CRITICAL: audit.log write failed: " + e.getMessage());
            return; // do not advance the in-memory chain past a line that never reached disk
        }
        lastHash = entryHash;
        entryCount++;
        writeHead();

        String display = "[" + entryHash.substring(0, 10) + "] " + ts + " | "
                + safe(actorId) + " (" + safe(role) + ") | " + safe(ip)
                + " | " + safe(action) + " | " + safe(detail);
        recentEntries.addFirst(display);
        while (recentEntries.size() > RECENT_LIMIT) recentEntries.removeLast();
    }

    /** Recomputes every HMAC link from GENESIS and checks the signed head anchor. */
    public synchronized IntegrityReport verifyIntegrity() {
        Anchor anchor = readAnchor();
        if (!auditFile.exists()) {
            if (anchor != null && anchor.count > 0) {
                return new IntegrityReport(false, 0, 0, GENESIS_HASH,
                        "audit.log is missing but the signed anchor records " + anchor.count + " entries.");
            }
            return new IntegrityReport(true, 0, -1, GENESIS_HASH, "No audit entries yet.");
        }
        int lineNum = 0;
        String expectedPrev = GENESIS_HASH;
        String hashAtAnchor = anchor != null && anchor.count == 0 ? GENESIS_HASH : null;
        try (BufferedReader br = new BufferedReader(new FileReader(auditFile))) {
            String line;
            while ((line = br.readLine()) != null) {
                if (line.trim().isEmpty()) continue;
                lineNum++;
                String[] parts = line.split("\\|", 8);
                if (parts.length < 8) {
                    return new IntegrityReport(false, lineNum, lineNum, expectedPrev,
                            "Malformed audit record at line " + lineNum);
                }
                String storedHash = parts[0];
                String storedPrev = parts[1];
                String body = parts[2] + "|" + parts[3] + "|" + parts[4] + "|"
                        + parts[5] + "|" + parts[6] + "|" + parts[7];
                if (!SecurityUtil.constantTimeEquals(expectedPrev, storedPrev)) {
                    return new IntegrityReport(false, lineNum, lineNum, expectedPrev,
                            "Broken previous-hash link at line " + lineNum);
                }
                String recomputed = SecurityUtil.hmacSha256Hex(hmacKey, storedPrev + "|" + body);
                if (!SecurityUtil.constantTimeEquals(recomputed, storedHash)) {
                    return new IntegrityReport(false, lineNum, lineNum, expectedPrev,
                            "Hash mismatch (tampered content or forged chain) at line " + lineNum);
                }
                expectedPrev = storedHash;
                if (anchor != null && lineNum == anchor.count) hashAtAnchor = storedHash;
            }
        } catch (IOException e) {
            return new IntegrityReport(false, lineNum, lineNum, expectedPrev, "I/O error: " + e.getMessage());
        }

        if (anchor == null) {
            if (lineNum > 0) {
                return new IntegrityReport(false, lineNum, lineNum, expectedPrev,
                        "Signed audit.head anchor is missing or forged; tail truncation cannot be ruled out.");
            }
        } else {
            if (lineNum < anchor.count) {
                return new IntegrityReport(false, lineNum, lineNum + 1, expectedPrev,
                        "Truncation detected: log holds " + lineNum + " entries but the signed anchor records " + anchor.count + ".");
            }
            if (lineNum > anchor.count + 1) {
                return new IntegrityReport(false, lineNum, anchor.count + 1, expectedPrev,
                        "Entries exist beyond the signed anchor (" + anchor.count + "); they were not written by this service.");
            }
            if (hashAtAnchor == null || !SecurityUtil.constantTimeEquals(hashAtAnchor, anchor.hash)) {
                return new IntegrityReport(false, lineNum, anchor.count, expectedPrev,
                        "Anchor mismatch: entry " + anchor.count + " does not match the signed head hash.");
            }
        }
        return new IntegrityReport(true, lineNum, -1, expectedPrev,
                "All " + lineNum + " audit records verified intact (keyed chain + signed anchor).");
    }

    public synchronized String getRecentJson() {
        List<String> copy = new ArrayList<String>(recentEntries);
        List<String> quoted = new ArrayList<String>();
        for (String s : copy) quoted.add("\"" + JsonUtil.escape(s) + "\"");
        return JsonUtil.array(quoted);
    }

    public synchronized int getEntryCount() { return entryCount; }

    // ------------------------------------------------------------------ internals

    private static final class Anchor {
        final int count;
        final String hash;
        Anchor(int count, String hash) { this.count = count; this.hash = hash; }
    }

    private void writeHead() {
        String payload = entryCount + "|" + lastHash;
        String line = payload + "|" + SecurityUtil.hmacSha256Hex(hmacKey, "audit-head|" + payload);
        AtomicFiles.writeLinesOrWarn(headFile, Collections.singletonList(line));
    }

    private Anchor readAnchor() {
        List<String> lines = AtomicFiles.readLines(headFile);
        if (lines.isEmpty()) return null;
        String[] p = lines.get(0).trim().split("\\|");
        if (p.length != 3) return null;
        String expected = SecurityUtil.hmacSha256Hex(hmacKey, "audit-head|" + p[0] + "|" + p[1]);
        if (!SecurityUtil.constantTimeEquals(expected, p[2])) return null;
        try {
            return new Anchor(Integer.parseInt(p[0]), p[1]);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private void initChain() {
        String legacyHead = null;
        if (auditFile.isFile() && auditFile.length() > 0) {
            String firstLine = firstNonEmptyLine();
            if (firstLine != null && isLegacyFirstLine(firstLine)) {
                legacyHead = archiveLegacyLog();
            }
        }
        if (auditFile.isFile() && auditFile.length() > 0) {
            loadExistingChain();
        } else {
            lastHash = GENESIS_HASH;
            entryCount = 0;
            writeHead();
            log("SYSTEM", "DAEMON", "127.0.0.1", "CHAIN_START",
                    "keyed HMAC-SHA256 chain v2; legacy_head=" + (legacyHead == null ? "none" : legacyHead));
        }
    }

    private String firstNonEmptyLine() {
        try (BufferedReader br = new BufferedReader(new FileReader(auditFile))) {
            String line;
            while ((line = br.readLine()) != null) if (!line.trim().isEmpty()) return line;
        } catch (IOException ignored) { }
        return null;
    }

    /** True when the first record verifies as an unkeyed SHA-256 link (v1.0 format) but not as a keyed one. */
    private boolean isLegacyFirstLine(String line) {
        String[] p = line.split("\\|", 8);
        if (p.length < 8) return false;
        String body = p[2] + "|" + p[3] + "|" + p[4] + "|" + p[5] + "|" + p[6] + "|" + p[7];
        String keyed = SecurityUtil.hmacSha256Hex(hmacKey, p[1] + "|" + body);
        if (SecurityUtil.constantTimeEquals(keyed, p[0])) return false;
        return SecurityUtil.constantTimeEquals(SecurityUtil.sha256Hex(p[1] + "|" + body), p[0]);
    }

    private String archiveLegacyLog() {
        String head = "unknown";
        String status = "legacy chain not verified";
        try (BufferedReader br = new BufferedReader(new FileReader(auditFile))) {
            String prev = GENESIS_HASH, line;
            int n = 0;
            boolean ok = true;
            while ((line = br.readLine()) != null) {
                if (line.trim().isEmpty()) continue;
                n++;
                String[] p = line.split("\\|", 8);
                if (p.length < 8 || !p[1].equals(prev)) { ok = false; break; }
                String body = p[2] + "|" + p[3] + "|" + p[4] + "|" + p[5] + "|" + p[6] + "|" + p[7];
                if (!SecurityUtil.sha256Hex(p[1] + "|" + body).equals(p[0])) { ok = false; break; }
                prev = p[0];
            }
            head = prev;
            status = ok ? "legacy chain verified intact (" + n + " entries)" : "legacy chain was ALREADY BROKEN near entry " + n;
        } catch (IOException ignored) { }
        File archive = new File(auditFile.getParentFile(), "audit.legacy-" + System.currentTimeMillis() + ".log");
        try {
            Files.move(auditFile.toPath(), archive.toPath(), StandardCopyOption.REPLACE_EXISTING);
            System.out.println("[LanLink] Archived v1.0 audit log -> " + archive.getName() + " (" + status + ")");
        } catch (IOException e) {
            System.err.println("[LanLink] Could not archive legacy audit log: " + e.getMessage());
        }
        return head;
    }

    private void loadExistingChain() {
        try (BufferedReader br = new BufferedReader(new FileReader(auditFile))) {
            String line;
            while ((line = br.readLine()) != null) {
                String[] p = line.split("\\|", 8);
                if (p.length == 8) {
                    lastHash = p[0];
                    entryCount++;
                    String display = "[" + p[0].substring(0, Math.min(10, p[0].length())) + "] "
                            + p[2] + " | " + p[3] + " (" + p[4] + ") | " + p[5] + " | " + p[6] + " | " + p[7];
                    recentEntries.addFirst(display);
                    if (recentEntries.size() > RECENT_LIMIT) recentEntries.removeLast();
                }
            }
        } catch (IOException ignored) { }
    }

    private static byte[] loadOrCreateKey(File keyFile) {
        try {
            File dir = keyFile.getAbsoluteFile().getParentFile();
            if (dir != null && !dir.exists()) dir.mkdirs();
            if (keyFile.isFile()) {
                byte[] k = Files.readAllBytes(keyFile.toPath());
                if (k.length == 32) return k;
                throw new IOException("audit key must be exactly 32 bytes: " + keyFile.getAbsolutePath());
            }
            byte[] k = SecurityUtil.generateRandomKey(32);
            Files.write(keyFile.toPath(), k);
            try {
                Files.setPosixFilePermissions(keyFile.toPath(), java.util.EnumSet.of(
                        java.nio.file.attribute.PosixFilePermission.OWNER_READ,
                        java.nio.file.attribute.PosixFilePermission.OWNER_WRITE));
            } catch (Exception ignored) { /* non-POSIX filesystem */ }
            return k;
        } catch (IOException e) {
            throw new IllegalStateException("Unable to load audit HMAC key: " + e.getMessage(), e);
        }
    }

    private static String safe(String s) {
        if (s == null) return "-";
        return s.replace("|", "/").replace("\r", " ").replace("\n", " ").trim();
    }
}
