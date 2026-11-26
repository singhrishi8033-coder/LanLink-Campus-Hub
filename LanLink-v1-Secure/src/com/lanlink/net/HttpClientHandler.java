package com.lanlink.net;

import com.lanlink.model.ChatMessage;
import com.lanlink.model.NoticeItem;
import com.lanlink.model.Poll;
import com.lanlink.model.RoomInfo;
import com.lanlink.model.SharedFileItem;
import com.lanlink.model.UserAccount;
import com.lanlink.service.AuthService;
import com.lanlink.service.EventBroadcaster;
import com.lanlink.service.FileService;
import com.lanlink.util.JsonUtil;
import com.lanlink.util.MimeTypeResolver;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Request handler (v1.1 hardened).
 *
 * Protocol limits: 8 KB per header line, 64 headers, 32 KB total headers, 10 s total to deliver headers
 * (slow-loris), 64 KB JSON bodies, no chunked uploads. No CORS headers (the app is same-origin; v1.0's
 * wildcard CORS is gone). Session tokens are accepted ONLY from the Authorization header; downloads use
 * short-lived IP-bound tickets. Idle long-poll connections are detached from the worker thread.
 */
public class HttpClientHandler implements Runnable {
    public static final int HEADER_READ_TIMEOUT_MS = 10_000;
    static final int BODY_TIMEOUT_MS = 30_000;
    static final int MAX_LINE = 8192;
    static final int MAX_HEADERS = 64;
    static final int MAX_HEADER_BYTES = 32 * 1024;
    static final int MAX_JSON_BODY = 64 * 1024;
    static final long LONG_POLL_MS = 15_000L;
    /** At most this many uploads stream at once hub-wide; the rest get a polite 503 and can retry. */
    static final java.util.concurrent.Semaphore UPLOAD_SLOTS = new java.util.concurrent.Semaphore(4);
    /** After a 60 s grace period an upload must average at least this many bytes/second (slow-drip defence). */
    static final long MIN_UPLOAD_BPS = 20L * 1024L;

    private static final String CSP = "default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; "
            + "script-src 'self'; connect-src 'self'; font-src 'self'; manifest-src 'self'; worker-src 'self'; "
            + "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

    private static final Set<String> HONEYPOT_PATHS = new HashSet<String>(Arrays.asList(
            "/admin-backup", "/backup.zip", "/.env", "/wp-login.php", "/phpmyadmin", "/server-status",
            "/config.php", "/admin.php", "/db.sql", "/users.db"));

    private static final class HttpError extends RuntimeException {
        final int status;
        HttpError(int status, String message) { super(message); this.status = status; }
    }

    private final Socket socket;
    private final ServerContext ctx;
    private final Runnable onClose;
    private final AtomicBoolean closed = new AtomicBoolean(false);
    private volatile boolean detached = false;
    private boolean responseStarted = false;
    private String webCanonical;

    public HttpClientHandler(Socket socket, ServerContext ctx, Runnable onClose) {
        this.socket = socket;
        this.ctx = ctx;
        this.onClose = onClose;
    }

    // ------------------------------------------------------------------ lifecycle

    @Override
    public void run() {
        OutputStream out = null;
        try {
            out = socket.getOutputStream();
            InputStream in = new BufferedInputStream(socket.getInputStream(), 8192);
            String ip = socket.getInetAddress().getHostAddress();
            handle(in, out, ip);
        } catch (SocketTimeoutException e) {
            if (!responseStarted && out != null) trySend(out, 408, jsonError("Request timed out.", null));
        } catch (HttpError e) {
            if (!responseStarted && out != null) trySend(out, e.status, jsonError(e.getMessage(), null));
        } catch (AuthService.AuthException e) {
            if (!responseStarted && out != null) trySend(out, e.status, jsonError(e.getMessage(), e.code));
        } catch (SecurityException e) {
            if (!responseStarted && out != null) trySend(out, 403, jsonError(e.getMessage(), null));
        } catch (IllegalArgumentException e) {
            if (!responseStarted && out != null) trySend(out, 400, jsonError(e.getMessage(), null));
        } catch (IOException e) {
            // client went away mid-request; nothing to report
        } catch (Exception e) {
            StringWriter sw = new StringWriter();
            e.printStackTrace(new PrintWriter(sw));
            System.err.println("[LanLink] Unhandled error: " + sw);
            if (!responseStarted && out != null) trySend(out, 500, jsonError("Internal server error.", null));
        } finally {
            if (!detached) closeSocket();
        }
    }

    private void closeSocket() {
        if (closed.compareAndSet(false, true)) {
            try { socket.close(); } catch (IOException ignored) { }
            if (onClose != null) onClose.run();
        }
    }

    private void trySend(OutputStream out, int status, String json) {
        try { sendJson(out, status, json); } catch (IOException ignored) { }
    }

    // -------------------------------------------------------------------- parsing

    private void handle(InputStream in, OutputStream out, String ip) throws IOException {
        long deadline = System.currentTimeMillis() + HEADER_READ_TIMEOUT_MS;
        String requestLine = readLine(in, deadline);
        if (requestLine == null || requestLine.isEmpty()) return;
        String[] parts = requestLine.split(" ");
        if (parts.length != 3 || !parts[2].startsWith("HTTP/1.")) throw new HttpError(400, "Malformed request line.");
        String method = parts[0].toUpperCase();
        String target = parts[1];

        Map<String, String> headers = new HashMap<String, String>();
        int count = 0;
        int total = 0;
        String line;
        while ((line = readLine(in, deadline)) != null && !line.isEmpty()) {
            total += line.length() + 2;
            if (++count > MAX_HEADERS || total > MAX_HEADER_BYTES) {
                throw new HttpError(431, "Request headers too large.");
            }
            int colon = line.indexOf(':');
            if (colon <= 0) throw new HttpError(400, "Malformed header.");
            String name = line.substring(0, colon).trim().toLowerCase();
            String value = line.substring(colon + 1).trim();
            if (name.equals("content-length") && headers.containsKey(name)) {
                throw new HttpError(400, "Duplicate Content-Length.");
            }
            headers.put(name, value);
        }
        if (line == null) return; // connection closed before the blank line
        socket.setSoTimeout(BODY_TIMEOUT_MS);

        if (headers.containsKey("transfer-encoding")) {
            throw new HttpError(411, "Chunked uploads are not supported. Send a Content-Length.");
        }
        long contentLength = 0L;
        if (headers.containsKey("content-length")) {
            try {
                contentLength = Long.parseLong(headers.get("content-length"));
            } catch (NumberFormatException e) {
                throw new HttpError(400, "Invalid Content-Length.");
            }
            if (contentLength < 0) throw new HttpError(400, "Invalid Content-Length.");
        }

        String path = target;
        Map<String, String> query = new HashMap<String, String>();
        int q = target.indexOf('?');
        if (q >= 0) {
            path = target.substring(0, q);
            parseQuery(target.substring(q + 1), query);
        }
        route(method, path, query, headers, ip, in, out, contentLength);
    }

    private static void parseQuery(String raw, Map<String, String> into) {
        for (String pair : raw.split("&")) {
            if (pair.isEmpty()) continue;
            int eq = pair.indexOf('=');
            try {
                String k = URLDecoder.decode(eq >= 0 ? pair.substring(0, eq) : pair, "UTF-8");
                String v = eq >= 0 ? URLDecoder.decode(pair.substring(eq + 1), "UTF-8") : "";
                into.put(k, v);
            } catch (Exception ignored) { /* skip undecodable pair */ }
        }
    }

    /** Reads one CRLF line with a hard length cap and an overall deadline (slow-loris defence). */
    private static String readLine(InputStream in, long deadline) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream(128);
        int b;
        while ((b = in.read()) != -1) {
            if (System.currentTimeMillis() > deadline) throw new SocketTimeoutException("header deadline");
            if (b == '\n') break;
            if (b != '\r') {
                buf.write(b);
                if (buf.size() > MAX_LINE) throw new HttpError(431, "Header line too long.");
            }
        }
        if (b == -1 && buf.size() == 0) return null;
        return new String(buf.toByteArray(), StandardCharsets.ISO_8859_1);
    }

    private static String readBody(InputStream in, long len) throws IOException {
        if (len <= 0) return "";
        if (len > MAX_JSON_BODY) throw new HttpError(413, "Request body too large.");
        byte[] data = new byte[(int) len];
        int off = 0;
        while (off < data.length) {
            int r = in.read(data, off, data.length - off);
            if (r < 0) throw new HttpError(400, "Request body ended early.");
            off += r;
        }
        return new String(data, StandardCharsets.UTF_8);
    }

    // -------------------------------------------------------------------- routing

    private void route(String method, String path, Map<String, String> q, Map<String, String> h, String ip,
                       InputStream in, OutputStream out, long contentLength) throws IOException {
        boolean get = "GET".equals(method);
        boolean post = "POST".equals(method);
        String lower = path.toLowerCase();

        if (HONEYPOT_PATHS.contains(lower) || lower.startsWith("/.git") || lower.startsWith("/wp-")
                || lower.startsWith("/phpmyadmin") || lower.startsWith("/cgi-bin")) {
            honeypot(out, ip, method, path);
            return;
        }
        if ("OPTIONS".equals(method)) {            // no CORS: same-origin only
            sendRaw(out, 204, "text/plain", new byte[0], null);
            return;
        }
        if (!get && !post) {
            sendJson(out, 405, jsonError("Method not allowed.", null));
            return;
        }

        // ---------- public endpoints
        if (get && "/api/info".equals(path)) {
            sendJson(out, 200, "{\"hubName\":" + JsonUtil.str(ctx.hubName)
                    + ",\"version\":" + JsonUtil.str(com.lanlink.util.AppConstants.APP_VERSION)
                    + ",\"lanUrl\":" + JsonUtil.str((ctx.tlsEnabled ? "https" : "http") + "://" + ctx.localIp + ":" + ctx.port)
                    + ",\"tls\":" + ctx.tlsEnabled
                    + ",\"inviteRequired\":" + ctx.auth.isInviteRequired()
                    + ",\"eventVersion\":" + ctx.broadcaster.getVersion() + "}");
            return;
        }
        if (post && ("/api/auth/register".equals(path) || "/api/auth/login".equals(path))) {
            if (!ctx.authLimiter.allow("auth:" + ip)) {
                sendJson(out, 429, jsonError("Too many attempts from your device. Wait a minute.", "RATE_LIMIT"));
                return;
            }
            Map<String, String> b = JsonUtil.parseFlatObject(readBody(in, contentLength));
            if ("/api/auth/register".equals(path)) {
                ctx.auth.register(b.get("rollNumber"), b.get("displayName"), b.get("password"), b.get("invite"), ip);
            }
            AuthService.Session s = ctx.auth.login(b.get("rollNumber"), b.get("password"), b.get("otp"), ip);
            UserAccount acc = ctx.auth.authenticate(s.token, ip);
            sendJson(out, 200, "{\"token\":" + JsonUtil.str(s.token) + ",\"user\":" + acc.toPublicJson() + "}");
            return;
        }
        if (post && "/api/auth/logout".equals(path)) {
            ctx.auth.logout(bearer(h), ip);
            sendJson(out, 200, "{\"ok\":true}");
            return;
        }
        if (get && "/api/files/download".equals(path)) {
            handleDownload(out, ip, q.get("ticket"));
            return;
        }

        // ---------- static web app
        if (get && !path.startsWith("/api/")) {
            serveStatic(out, path);
            return;
        }
        if (!path.startsWith("/api/")) {
            sendJson(out, 404, jsonError("Not found.", null));
            return;
        }

        // ---------- authenticated API
        String token = bearer(h);
        UserAccount user = ctx.auth.authenticate(token, ip);
        if (user == null) {
            sendJson(out, 401, jsonError("Please sign in again.", "AUTH"));
            return;
        }
        if (user.isMustChangePassword() && !"/api/auth/me".equals(path) && !"/api/auth/password".equals(path)) {
            sendJson(out, 403, jsonError("You must change your temporary password first.", "PASSWORD_CHANGE_REQUIRED"));
            return;
        }
        if (!"/api/events".equals(path)) {
            boolean ok = post ? ctx.writeLimiter.allow("w:" + user.getRollNumber())
                              : ctx.readLimiter.allow("r:" + user.getRollNumber());
            if (!ok) {
                sendJson(out, 429, jsonError("You are going too fast. Please slow down.", "RATE_LIMIT"));
                return;
            }
        }

        // ----- session & account
        if (get && "/api/auth/me".equals(path)) {
            sendJson(out, 200, "{\"user\":" + user.toPublicJson() + "}");
            return;
        }
        if (post && "/api/auth/password".equals(path)) {
            Map<String, String> b = JsonUtil.parseFlatObject(readBody(in, contentLength));
            ctx.auth.changePassword(user, b.get("oldPassword"), b.get("newPassword"), token, ip);
            sendJson(out, 200, "{\"ok\":true}");
            return;
        }
        if (post && "/api/auth/totp/setup".equals(path)) {
            String[] s = ctx.auth.beginTotpSetup(user);
            sendJson(out, 200, "{\"secret\":" + JsonUtil.str(s[0]) + ",\"uri\":" + JsonUtil.str(s[1]) + "}");
            return;
        }
        if (post && "/api/auth/totp/enable".equals(path)) {
            Map<String, String> b = JsonUtil.parseFlatObject(readBody(in, contentLength));
            ctx.auth.confirmTotp(user, b.get("code"), ip);
            sendJson(out, 200, "{\"ok\":true}");
            return;
        }
        if (post && "/api/auth/totp/disable".equals(path)) {
            Map<String, String> b = JsonUtil.parseFlatObject(readBody(in, contentLength));
            ctx.auth.disableTotp(user, b.get("password"), b.get("code"), ip);
            sendJson(out, 200, "{\"ok\":true}");
            return;
        }

        // ----- realtime
        if (get && "/api/events".equals(path)) {
            long since = parseLong(q.get("since"), 0L);
            detached = true;                         // parked: this worker thread is released immediately
            final OutputStream o = out;
            ctx.broadcaster.waitAsync(since, LONG_POLL_MS, new EventBroadcaster.Listener() {
                @Override
                public void onChange(long version, String scopesJson) {
                    try {
                        sendJson(o, 200, "{\"version\":" + version + ",\"scopes\":" + scopesJson + "}");
                    } catch (IOException ignored) {
                    } finally {
                        closeSocket();
                    }
                }
            });
            return;
        }

        // ----- rooms
        if (get && "/api/rooms".equals(path)) {
            sendJson(out, 200, "{\"rooms\":" + ctx.data.roomsJson(user, parseSeen(q.get("seen"))) + "}");
            return;
        }
        if (post && "/api/rooms".equals(path)) {
            Map<String, String> b = JsonUtil.parseFlatObject(readBody(in, contentLength));
            RoomInfo r = ctx.data.createRoom(user, b.get("roomId"), b.get("title"), b.get("pin"), ip);
            sendJson(out, 200, "{\"room\":" + r.toPublicJson() + "}");
            return;
        }
        if (post && "/api/rooms/unlock".equals(path)) {
            Map<String, String> b = JsonUtil.parseFlatObject(readBody(in, contentLength));
            ctx.data.unlockRoom(user, b.get("roomId"), b.get("pin"), ip);
            sendJson(out, 200, "{\"ok\":true}");
            return;
        }

        // ----- messages
        if (get && "/api/messages".equals(path)) {
            sendJson(out, 200, messagesJson(ctx.data.getMessages(user, q.get("room"))));
            return;
        }
        if (get && "/api/messages/search".equals(path)) {
            sendJson(out, 200, messagesJson(ctx.data.searchMessages(user, q.get("room"), q.get("q"))));
            return;
        }
        if (post && "/api/messages".equals(path)) {
            Map<String, String> b = JsonUtil.parseFlatObject(readBody(in, contentLength));
            long ttl = Math.max(0L, Math.min(parseLong(b.get("ttl"), 0L), 7L * 24L * 3600L));
            ChatMessage m = ctx.data.postMessage(user, b.get("roomId"), b.get("content"), b.get("replyTo"), ttl, ip);
            sendJson(out, 200, "{\"message\":" + m.toJson() + "}");
            return;
        }
        if (post && "/api/messages/react".equals(path)) {
            Map<String, String> b = JsonUtil.parseFlatObject(readBody(in, contentLength));
            ctx.data.reactToMessage(user, parseLong(b.get("id"), -1L), b.get("emoji"));
            sendJson(out, 200, "{\"ok\":true}");
            return;
        }
        if (post && "/api/messages/edit".equals(path)) {
            Map<String, String> b = JsonUtil.parseFlatObject(readBody(in, contentLength));
            ChatMessage m = ctx.data.editMessage(user, parseLong(b.get("id"), -1L), b.get("content"), ip);
            sendJson(out, 200, "{\"message\":" + m.toJson() + "}");
            return;
        }
        if (post && "/api/messages/delete".equals(path)) {
            Map<String, String> b = JsonUtil.parseFlatObject(readBody(in, contentLength));
            ctx.data.deleteMessage(user, parseLong(b.get("id"), -1L), ip);
            sendJson(out, 200, "{\"ok\":true}");
            return;
        }

        // ----- notices
        if (get && "/api/notices".equals(path)) {
            List<String> items = new ArrayList<String>();
            for (NoticeItem n : ctx.data.getNotices()) items.add(n.toJson());
            sendJson(out, 200, "{\"notices\":" + JsonUtil.array(items) + "}");
            return;
        }
        if (post && "/api/notices".equals(path)) {
            Map<String, String> b = JsonUtil.parseFlatObject(readBody(in, contentLength));
            NoticeItem n = ctx.data.postNotice(user, b.get("title"), b.get("content"), b.get("priority"), ip);
            sendJson(out, 200, "{\"notice\":" + n.toJson() + "}");
            return;
        }

        // ----- polls
        if (get && "/api/polls".equals(path)) {
            sendJson(out, 200, "{\"polls\":" + ctx.polls.listJson(user, q.get("room")) + "}");
            return;
        }
        if (post && "/api/polls".equals(path)) {
            Map<String, String> b = JsonUtil.parseFlatObject(readBody(in, contentLength));
            Poll p = ctx.polls.create(user, b.get("roomId"), b.get("question"), b.get("options"), ip);
            sendJson(out, 200, "{\"poll\":" + p.toJson(user.getRollNumber()) + "}");
            return;
        }
        if (post && "/api/polls/vote".equals(path)) {
            Map<String, String> b = JsonUtil.parseFlatObject(readBody(in, contentLength));
            ctx.polls.vote(user, parseLong(b.get("id"), -1L), (int) parseLong(b.get("option"), -1L), ip);
            sendJson(out, 200, "{\"ok\":true}");
            return;
        }
        if (post && "/api/polls/close".equals(path)) {
            Map<String, String> b = JsonUtil.parseFlatObject(readBody(in, contentLength));
            ctx.polls.close(user, parseLong(b.get("id"), -1L), ip);
            sendJson(out, 200, "{\"ok\":true}");
            return;
        }

        // ----- files
        if (get && "/api/files".equals(path)) {
            List<String> items = new ArrayList<String>();
            for (SharedFileItem f : ctx.files.listFiles()) items.add(f.toJson());
            sendJson(out, 200, "{\"files\":" + JsonUtil.array(items)
                    + ",\"usedBytes\":" + ctx.files.getUserUsedBytes(user.getRollNumber())
                    + ",\"quotaBytes\":" + ctx.files.getUserQuotaBytes()
                    + ",\"maxFileBytes\":" + com.lanlink.util.AppConstants.MAX_UPLOAD_BYTES + "}");
            return;
        }
        if (post && "/api/files".equals(path)) {
            if (contentLength <= 0) throw new HttpError(411, "Content-Length is required for uploads.");
            String name = q.get("name");
            int ttl = (int) Math.max(0L, Math.min(parseLong(q.get("ttl"), 0L), 24L * 365L));
            InputStream limited = new LimitedInputStream(in, contentLength);
            if (!UPLOAD_SLOTS.tryAcquire()) {
                sendJson(out, 503, jsonError("The hub is busy receiving other uploads. Try again in a minute.", "BUSY"));
                return;
            }
            SharedFileItem item;
            try {
                item = ctx.files.saveUpload(user, name, limited, contentLength, ip, ttl);
            } catch (IOException e) {
                // signature/extension rejections and short bodies are user-facing; tell the uploader why
                throw new HttpError(400, e.getMessage() == null ? "Upload rejected." : e.getMessage());
            } finally {
                UPLOAD_SLOTS.release();
            }
            try {
                ctx.data.postMessage(user, "general", "Shared a file: " + item.getFileName()
                        + " (" + item.getHumanSize() + ")", "", ip);
            } catch (RuntimeException ignored) { /* muted or similar: the upload itself succeeded */ }
            sendJson(out, 200, "{\"file\":" + item.toJson() + "}");
            return;
        }
        if (post && "/api/files/ticket".equals(path)) {
            Map<String, String> b = JsonUtil.parseFlatObject(readBody(in, contentLength));
            SharedFileItem item = ctx.files.getFileItem(b.get("name"));      // throws if missing
            String t = ctx.auth.issueTicket(user, item.getFileName(), ip);
            sendJson(out, 200, "{\"ticket\":" + JsonUtil.str(t) + ",\"expiresInSec\":" + (AuthService.TICKET_TTL_MS / 1000L) + "}");
            return;
        }
        if (post && "/api/files/delete".equals(path)) {
            Map<String, String> b = JsonUtil.parseFlatObject(readBody(in, contentLength));
            ctx.files.deleteFile(user, b.get("name"), ip);
            sendJson(out, 200, "{\"ok\":true}");
            return;
        }

        // ----- admin / moderation
        if (get && "/api/users".equals(path)) {
            requireMod(user);
            List<String> items = new ArrayList<String>();
            for (UserAccount u : ctx.auth.listUsers()) items.add(u.toPublicJson());
            sendJson(out, 200, "{\"users\":" + JsonUtil.array(items) + "}");
            return;
        }
        if (get && "/api/admin/security".equals(path)) {
            requireMod(user);
            sendJson(out, 200, ctx.auth.securityJson());
            return;
        }
        if (get && "/api/admin/audit".equals(path)) {
            requireMod(user);
            sendJson(out, 200, "{\"entries\":" + ctx.audit.getRecentJson()
                    + ",\"integrity\":" + ctx.audit.verifyIntegrity().toJson() + "}");
            return;
        }
        if (post && path.startsWith("/api/admin/")) {
            Map<String, String> b = JsonUtil.parseFlatObject(readBody(in, contentLength));
            String roll = b.get("rollNumber");
            if ("/api/admin/mute".equals(path)) {
                ctx.auth.setUserMuted(user, roll, Boolean.parseBoolean(b.get("muted")), ip);
            } else if ("/api/admin/role".equals(path)) {
                ctx.auth.setUserRole(user, roll, b.get("role"), ip);
            } else if ("/api/admin/unlock".equals(path)) {
                ctx.auth.unlockAccount(user, roll, ip);
            } else if ("/api/admin/revoke".equals(path)) {
                ctx.auth.revokeSessions(user, roll, ip);
            } else if ("/api/admin/totp-reset".equals(path)) {
                ctx.auth.adminResetTotp(user, roll, ip);
            } else {
                sendJson(out, 404, jsonError("Not found.", null));
                return;
            }
            sendJson(out, 200, "{\"ok\":true}");
            return;
        }

        sendJson(out, 404, jsonError("Not found.", null));
    }

    private static void requireMod(UserAccount u) {
        if (!u.isModeratorOrAdmin()) throw new SecurityException("Moderator or Admin role required.");
    }

    private static String bearer(Map<String, String> headers) {
        String a = headers.get("authorization");
        if (a != null && a.regionMatches(true, 0, "Bearer ", 0, 7)) return a.substring(7).trim();
        return null;
    }

    private static long parseLong(String s, long fallback) {
        try { return Long.parseLong(s.trim()); } catch (Exception e) { return fallback; }
    }

    private static Map<String, Long> parseSeen(String raw) {
        Map<String, Long> m = new HashMap<String, Long>();
        if (raw == null) return m;
        for (String pair : raw.split(",")) {
            int c = pair.lastIndexOf(':');
            if (c > 0) {
                try { m.put(pair.substring(0, c).toLowerCase(), Long.parseLong(pair.substring(c + 1))); }
                catch (NumberFormatException ignored) { }
            }
        }
        return m;
    }

    private static String messagesJson(List<ChatMessage> list) {
        List<String> items = new ArrayList<String>();
        for (ChatMessage m : list) items.add(m.toJson());
        return "{\"messages\":" + JsonUtil.array(items) + "}";
    }

    // ---------------------------------------------------------------- downloads

    private void handleDownload(OutputStream out, String ip, String ticketId) throws IOException {
        if (!ctx.downloadLimiter.allow("dl:" + ip)) {
            sendJson(out, 429, jsonError("Too many downloads. Please wait a moment.", "RATE_LIMIT"));
            return;
        }
        AuthService.Ticket t = ctx.auth.redeemTicket(ticketId, ip);
        if (t == null) {
            sendJson(out, 401, jsonError("Download link expired. Press Download again.", "TICKET"));
            return;
        }
        FileService.VerifiedDownload d = ctx.files.openDownload(t.fileName);
        String name = d.item.getFileName();
        String head = "HTTP/1.1 200 OK\r\n"
                + "Content-Type: " + MimeTypeResolver.resolve(name) + "\r\n"
                + "Content-Disposition: attachment; filename=\"" + name + "\"\r\n"
                + "Content-Length: " + d.item.getSizeBytes() + "\r\n"
                + securityHeaders(false)
                + "Content-Security-Policy: sandbox; default-src 'none'\r\n"
                + "Cache-Control: no-store\r\nConnection: close\r\n\r\n";
        responseStarted = true;
        OutputStream buffered = new BufferedOutputStream(out, 64 * 1024);
        buffered.write(head.getBytes(StandardCharsets.ISO_8859_1));
        ctx.files.streamDownload(d, buffered);   // chunk-authenticated; throws on tampering -> connection drops
        buffered.flush();
        ctx.audit.log(t.rollNumber, t.role, ip, "FILE_DOWNLOAD", name);
    }

    // ------------------------------------------------------------------ static

    private void serveStatic(OutputStream out, String path) throws IOException {
        String rel = "/".equals(path) ? "/index.html" : path;
        if (rel.indexOf("..") >= 0 || rel.indexOf('\\') >= 0 || rel.indexOf('\0') >= 0 || rel.indexOf(':') >= 0) {
            sendJson(out, 400, jsonError("Bad path.", null));
            return;
        }
        if (webCanonical == null) {
            webCanonical = ctx.webDir.getCanonicalPath() + File.separator;
        }
        File f = new File(ctx.webDir, rel.substring(1));
        if (!f.getCanonicalPath().startsWith(webCanonical) || f.getName().startsWith(".") || !f.isFile()) {
            sendJson(out, 404, jsonError("Not found.", null));
            return;
        }
        boolean html = f.getName().endsWith(".html");
        String cache = (f.getName().endsWith(".png")) ? "public, max-age=3600" : "no-cache";
        String head = "HTTP/1.1 200 OK\r\n"
                + "Content-Type: " + MimeTypeResolver.resolve(f.getName()) + "\r\n"
                + "Content-Length: " + f.length() + "\r\n"
                + securityHeaders(html)
                + "Cache-Control: " + cache + "\r\nConnection: close\r\n\r\n";
        responseStarted = true;
        out.write(head.getBytes(StandardCharsets.ISO_8859_1));
        try (InputStream fin = new BufferedInputStream(new FileInputStream(f), 16 * 1024)) {
            byte[] buf = new byte[16 * 1024];
            int n;
            while ((n = fin.read(buf)) != -1) out.write(buf, 0, n);
        }
        out.flush();
    }

    // -------------------------------------------------------------- honeypot

    private void honeypot(OutputStream out, String ip, String method, String path) throws IOException {
        if (ctx.honeypotLimiter.allow("hp:" + ip)) {
            String safePath = path.length() > 80 ? path.substring(0, 80) : path;
            ctx.audit.log("-", "ATTACKER?", ip, "HONEYPOT_HIT", method + " " + safePath.replaceAll("[^\\x20-\\x7E]", "?"));
            System.err.println("[LanLink] HONEYPOT HIT from " + ip + ": " + method + " " + safePath.replaceAll("[^\\x20-\\x7E]", "?"));
        }
        try { Thread.sleep(750L); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
        sendJson(out, 404, jsonError("Not found.", null));
    }

    // -------------------------------------------------------------- responses

    private static String reason(int status) {
        switch (status) {
            case 200: return "OK";
            case 204: return "No Content";
            case 400: return "Bad Request";
            case 401: return "Unauthorized";
            case 403: return "Forbidden";
            case 404: return "Not Found";
            case 405: return "Method Not Allowed";
            case 408: return "Request Timeout";
            case 411: return "Length Required";
            case 413: return "Payload Too Large";
            case 429: return "Too Many Requests";
            case 431: return "Request Header Fields Too Large";
            case 503: return "Service Unavailable";
            default:  return status >= 500 ? "Internal Server Error" : "OK";
        }
    }

    private static String securityHeaders(boolean withCsp) {
        return "X-Content-Type-Options: nosniff\r\n"
                + "X-Frame-Options: DENY\r\n"
                + "Referrer-Policy: no-referrer\r\n"
                + "Cross-Origin-Resource-Policy: same-origin\r\n"
                + "Permissions-Policy: camera=(), microphone=(), geolocation=()\r\n"
                + (withCsp ? "Content-Security-Policy: " + CSP + "\r\n" : "");
    }

    private static String jsonError(String message, String code) {
        return "{\"error\":" + JsonUtil.str(message == null ? "Error" : message)
                + (code != null ? ",\"code\":" + JsonUtil.str(code) : "") + "}";
    }

    private void sendJson(OutputStream out, int status, String json) throws IOException {
        sendRaw(out, status, "application/json; charset=UTF-8", json.getBytes(StandardCharsets.UTF_8), "no-store");
    }

    private void sendRaw(OutputStream out, int status, String type, byte[] body, String cache) throws IOException {
        StringBuilder sb = new StringBuilder(256);
        sb.append("HTTP/1.1 ").append(status).append(' ').append(reason(status)).append("\r\n");
        sb.append("Content-Type: ").append(type).append("\r\n");
        sb.append("Content-Length: ").append(body.length).append("\r\n");
        sb.append(securityHeaders(false));
        if (cache != null) sb.append("Cache-Control: ").append(cache).append("\r\n");
        sb.append("Connection: close\r\n\r\n");
        byte[] head = sb.toString().getBytes(StandardCharsets.ISO_8859_1);
        byte[] all = new byte[head.length + body.length];
        System.arraycopy(head, 0, all, 0, head.length);
        System.arraycopy(body, 0, all, head.length, body.length);
        synchronized (this) {
            out.write(all);
            out.flush();
        }
        responseStarted = true;
    }

    /** Never reads past the declared Content-Length so a short/long body cannot desync the stream. */
    private static final class LimitedInputStream extends InputStream {
        private final InputStream in;
        private long remaining;
        private long received;
        private final long startNanos = System.nanoTime();
        LimitedInputStream(InputStream in, long limit) { this.in = in; this.remaining = limit; }
        private void checkSpeed() throws IOException {
            long secs = (System.nanoTime() - startNanos) / 1_000_000_000L;
            if (secs > 60L && received / secs < MIN_UPLOAD_BPS) {
                throw new IOException("Upload is too slow (under 20 KB/s). Check your Wi-Fi and try again.");
            }
        }
        @Override public int read() throws IOException {
            if (remaining <= 0) return -1;
            int b = in.read();
            if (b >= 0) { remaining--; received++; }
            return b;
        }
        @Override public int read(byte[] b, int off, int len) throws IOException {
            if (remaining <= 0) return -1;
            int n = in.read(b, off, (int) Math.min(len, remaining));
            if (n > 0) { remaining -= n; received += n; checkSpeed(); }
            return n;
        }
    }
}
