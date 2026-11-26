package com.lanlink.net;

import com.lanlink.security.AuditService;
import com.lanlink.security.SecurityUtil;
import com.lanlink.service.AuthService;
import com.lanlink.service.EventBroadcaster;
import com.lanlink.service.FileService;
import com.lanlink.service.HubDataService;
import com.lanlink.service.PollService;

import java.io.File;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** End-to-end tests against a real in-process server on a random port (loopback). Run from the project root. */
public class HttpSecurityTest {
    static int passed = 0;
    static String base;
    static int port;
    static final HttpClient http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();

    public static void main(String[] args) throws Exception {
        File root = Files.createTempDirectory("lanlink_http").toFile();
        File web = new File("web");
        if (!web.isDirectory()) { System.out.println("[FAIL] run from the project root (web/ missing)"); System.exit(1); }
        AuditService audit = new AuditService(root);
        EventBroadcaster bc = new EventBroadcaster();
        AuthService auth = new AuthService(root, audit, null);          // random bootstrap password
        HubDataService data = new HubDataService(root, bc, audit);
        PollService polls = new PollService(root, data, bc, audit);
        FileService files = new FileService(root, root, null, 50L * 1024 * 1024, 200L * 1024 * 1024, 168, audit, bc);
        ServerContext ctx = new ServerContext("Test-Hub", "127.0.0.1", 0, false, web, auth, data, polls, files, audit, bc);
        HttpHubServer server = new HttpHubServer(ctx, 4, null, null);      // tiny pool on purpose
        server.start();
        port = server.getBoundPort();
        base = "http://127.0.0.1:" + port;
        DiscoveryService disc = new DiscoveryService(0, "Test|Hub", false, "127.0.0.1", port);
        disc.start();

        try {
            run(auth, audit, disc, root);
        } finally {
            server.shutdown();
            disc.stop();
        }
        System.out.println("\nALL " + passed + " HTTP SECURITY CHECKS PASSED");
        System.exit(0);
    }

    static void run(AuthService auth, AuditService audit, DiscoveryService disc, File root) throws Exception {
        // ---- public info, headers, CORS
        Resp info = get("/api/info", null);
        check(info.status == 200 && info.body.contains("Test-Hub"), "GET /api/info works");
        check(info.headers.get("access-control-allow-origin") == null, "No Access-Control-Allow-Origin header (CORS wildcard removed)");
        check("nosniff".equals(info.headers.get("x-content-type-options")), "nosniff header present");
        Resp page = get("/", null);
        check(page.status == 200 && page.headers.get("content-security-policy") != null, "Index served with a CSP");
        check(get("/../etc/passwd", null).status == 400 || get("/..%2fetc/passwd", null).status >= 400, "Path traversal on static files refused");
        check(get("/lanlink.properties", null).status == 404, "Files outside web/ are not served");

        // ---- header limits (raw sockets)
        String longHeader = "GET /api/info HTTP/1.1\r\nHost: x\r\nX-Pad: " + "a".repeat(9000) + "\r\n\r\n";
        check(rawStatus(longHeader) == 431, "Oversized header line gets 431");
        StringBuilder many = new StringBuilder("GET /api/info HTTP/1.1\r\nHost: x\r\n");
        for (int i = 0; i < 80; i++) many.append("X-H").append(i).append(": v\r\n");
        many.append("\r\n");
        check(rawStatus(many.toString()) == 431, "Too many headers gets 431");
        check(rawStatus("POST /api/auth/login HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n") == 411, "Chunked bodies refused");
        check(rawStatus("DELETE /api/info HTTP/1.1\r\nHost: x\r\n\r\n") == 405, "Unsupported method gets 405");

        // ---- honeypot
        int before = audit.getEntryCount();
        check(get("/.env", null).status == 404, "Honeypot path returns a plain 404");
        check(audit.getEntryCount() > before, "Honeypot hit is written to the audit log");

        // ---- login & forced change
        String boot = auth.getBootstrapAdminPassword();
        check(boot != null, "Bootstrap admin password exists");
        Resp bad = post("/api/auth/login", null, "{\"rollNumber\":\"ADMIN01\",\"password\":\"nope-nope-1\"}");
        check(bad.status == 401, "Bad login returns 401");
        Resp login = post("/api/auth/login", null, "{\"rollNumber\":\"ADMIN01\",\"password\":" + q(boot) + "}");
        check(login.status == 200, "Bootstrap admin can log in");
        String tok = field(login.body, "token");
        String other = field(post("/api/auth/login", null, "{\"rollNumber\":\"ADMIN01\",\"password\":" + q(boot) + "}").body, "token");
        check(get("/api/rooms", tok).status == 403 && get("/api/rooms", tok).body.contains("PASSWORD_CHANGE_REQUIRED"),
                "Temporary password blocks all APIs except change-password");
        check(get("/api/rooms?token=" + tok, null).status == 401, "?token= in the URL is NOT accepted");
        Resp chg = post("/api/auth/password", tok, "{\"oldPassword\":" + q(boot) + ",\"newPassword\":\"Hub-Admin#2026x\"}");
        check(chg.status == 200, "Admin changes the temporary password");
        Resp login2 = post("/api/auth/login", null, "{\"rollNumber\":\"ADMIN01\",\"password\":\"Hub-Admin#2026x\"}");
        String admin = field(login2.body, "token");
        check(get("/api/rooms", admin).status == 200, "APIs open after the change");
        check(get("/api/me-not-a-route", other).status == 401, "Other sessions are revoked by the password change");

        // ---- unauthenticated access
        check(get("/api/messages?room=general", null).status == 401, "Messages need auth");
        check(get("/api/files", null).status == 401, "File list needs auth");
        check(get("/api/admin/security", null).status == 401, "Admin API needs auth");

        // ---- member + RBAC
        check(post("/api/auth/register", null, "{\"rollNumber\":\"S001\",\"displayName\":\"Sam Student\",\"password\":\"Student#Pass1\"}").status == 200, "Registration works");
        String stu = field(post("/api/auth/login", null, "{\"rollNumber\":\"S001\",\"password\":\"Student#Pass1\"}").body, "token");
        check(get("/api/admin/security", stu).status == 403, "Student cannot open the admin dashboard");
        check(post("/api/admin/role", stu, "{\"rollNumber\":\"S001\",\"role\":\"ADMIN\"}").status == 403, "Student cannot self-promote");
        check(get("/api/admin/security", admin).status == 200, "Admin can open the dashboard");
        Resp audit1 = get("/api/admin/audit", admin);
        check(audit1.status == 200 && audit1.body.contains("\"integrity\"") && audit1.body.contains("\"valid\":true"), "Audit endpoint reports a valid chain");

        // ---- messages, edit, mentions, delete
        Resp m = post("/api/messages", stu, "{\"roomId\":\"general\",\"content\":\"hello @Hub Admin <b>x</b>\"}");
        check(m.status == 200, "Student posts a message");
        String id = field(m.body, "id");
        Resp ed = post("/api/messages/edit", stu, "{\"id\":" + id + ",\"content\":\"edited text\"}");
        check(ed.status == 200 && ed.body.contains("\"edited\":true"), "Author can edit within the window");
        check(post("/api/messages/edit", admin, "{\"id\":" + id + ",\"content\":\"hijack\"}").status == 403, "Other users cannot edit someone's message");
        check(get("/api/messages?room=general", stu).body.contains("edited text"), "Edit visible in history");

        // ---- polls
        Resp pl = post("/api/polls", stu, "{\"roomId\":\"general\",\"question\":\"Lunch?\",\"options\":\"Pizza\\nBiryani\"}");
        check(pl.status == 200, "Poll created");
        String pid = field(pl.body, "id");
        check(post("/api/polls/vote", stu, "{\"id\":" + pid + ",\"option\":1}").status == 200, "Vote accepted");
        check(post("/api/polls/vote", admin, "{\"id\":" + pid + ",\"option\":0}").status == 200, "Second voter accepted");
        Resp list = get("/api/polls?room=general", stu);
        check(list.body.contains("Biryani") && list.body.contains("\"myVote\":1"), "Poll shows my vote");
        check(post("/api/polls/close", admin, "{\"id\":" + pid + "}").status == 200, "Admin can close a poll");
        check(post("/api/polls/vote", stu, "{\"id\":" + pid + ",\"option\":0}").status >= 400, "Voting on a closed poll is refused");

        // ---- files via ticket
        byte[] pdf = ("%PDF-1.4\n" + "lecture notes ".repeat(30000)).getBytes(StandardCharsets.US_ASCII);
        Resp up = postBytes("/api/files?name=notes.pdf&ttl=24", stu, pdf);
        check(up.status == 200, "Upload accepted (" + pdf.length + " bytes)");
        check(get("/api/files/download?name=notes.pdf", stu).status == 401 || get("/api/files/download?name=notes.pdf", stu).status == 404, "Download by name/token alone is refused");
        check(get("/api/files/download?ticket=bogus", null).status == 401, "Bogus ticket refused");
        String ticket = field(post("/api/files/ticket", stu, "{\"name\":\"notes.pdf\"}").body, "ticket");
        HttpResponse<byte[]> dl = http.send(HttpRequest.newBuilder(URI.create(base + "/api/files/download?ticket=" + ticket)).build(), HttpResponse.BodyHandlers.ofByteArray());
        check(dl.statusCode() == 200 && java.util.Arrays.equals(dl.body(), pdf), "Ticket download returns the decrypted file byte-for-byte");
        check(dl.headers().firstValue("content-disposition").orElse("").contains("attachment"), "Download is forced as attachment");
        check(post("/api/files", stu, "{}").status >= 400, "Upload without Content-Length/name refused");
        byte[] exe = "MZ\u0090\u0000fake".getBytes(StandardCharsets.ISO_8859_1);
        check(postBytes("/api/files?name=evil.pdf", stu, exe).status == 400, "Executable disguised as PDF refused over HTTP");

        // ---- TOTP over HTTP
        Resp setup = post("/api/auth/totp/setup", stu, "{}");
        String secret = field(setup.body, "secret");
        String code = SecurityUtil.totpCode(SecurityUtil.base32Decode(secret), System.currentTimeMillis() / 30000L, 6);
        check(post("/api/auth/totp/enable", stu, "{\"code\":\"" + code + "\"}").status == 200, "2FA enabled with a valid code");
        Resp noOtp = post("/api/auth/login", null, "{\"rollNumber\":\"S001\",\"password\":\"Student#Pass1\"}");
        check(noOtp.status == 401 && noOtp.body.contains("OTP_REQUIRED"), "Login without a code is refused once 2FA is on");

        // ---- long-poll does not consume worker threads (pool = 4)
        long ver = Long.parseLong(field(get("/api/info", null).body, "eventVersion"));
        List<Socket> parked = new ArrayList<Socket>();
        for (int i = 0; i < 12; i++) {
            Socket s = new Socket("127.0.0.1", port);
            s.setSoTimeout(20000);
            s.getOutputStream().write(("GET /api/events?since=" + ver + " HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer " + admin + "\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
            s.getOutputStream().flush();
            parked.add(s);
        }
        Thread.sleep(400);
        long t0 = System.nanoTime();
        Resp quick = get("/api/info", null);
        long ms = (System.nanoTime() - t0) / 1_000_000L;
        check(quick.status == 200 && ms < 1500, "12 parked long-polls (pool of 4) do not block new requests (" + ms + " ms)");
        post("/api/messages", stu, "{\"roomId\":\"general\",\"content\":\"wake up\"}");
        String ev = readAll(parked.get(0));
        check(ev.contains("\"scopes\"") && ev.contains("messages:general"), "Parked long-poll is woken with a scoped change event");
        for (Socket s : parked) s.close();

        // ---- admin dashboard & actions
        Resp sec = get("/api/admin/security", admin);
        check(sec.status == 200 && sec.body.contains("sessions"), "Security dashboard JSON served");
        check(post("/api/admin/revoke", admin, "{\"rollNumber\":\"S001\"}").status == 200, "Admin revokes sessions");
        check(get("/api/rooms", stu).status == 401, "Revoked session no longer works");
        check(audit.verifyIntegrity().valid, "Audit chain is still valid after all of the above");

        // ---- discovery
        try (DatagramSocket ds = new DatagramSocket()) {
            ds.setSoTimeout(3000);
            byte[] req = "LANLINK_DISCOVER?v=1".getBytes(StandardCharsets.UTF_8);
            ds.send(new DatagramPacket(req, req.length, InetAddress.getByName("127.0.0.1"), disc.getBoundPort()));
            DatagramPacket rp = new DatagramPacket(new byte[512], 512);
            ds.receive(rp);
            String reply = new String(rp.getData(), 0, rp.getLength(), StandardCharsets.UTF_8);
            check(reply.startsWith("LANLINK_HUB|v1|Test/Hub|http|") && reply.endsWith("|" + port), "UDP discovery replies with hub name and port (" + reply + ")");
            byte[] junk = "hello".getBytes(StandardCharsets.UTF_8);
            ds.send(new DatagramPacket(junk, junk.length, InetAddress.getByName("127.0.0.1"), disc.getBoundPort()));
            ds.setSoTimeout(500);
            boolean silent = false;
            try { ds.receive(rp); } catch (java.net.SocketTimeoutException e) { silent = true; }
            check(silent, "Discovery ignores non-LanLink packets");
        }
    }

    // ------------------------------------------------------------------ helpers

    static final class Resp {
        int status; String body; java.util.Map<String, String> headers = new java.util.HashMap<String, String>();
    }

    static Resp get(String path, String token) throws Exception { return send("GET", path, token, null); }
    static Resp post(String path, String token, String json) throws Exception { return send("POST", path, token, json.getBytes(StandardCharsets.UTF_8)); }
    static Resp postBytes(String path, String token, byte[] data) throws Exception { return send("POST", path, token, data); }

    static Resp send(String method, String path, String token, byte[] body) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(base + path));
        if (token != null) b.header("Authorization", "Bearer " + token);
        if (body != null) b.header("Content-Type", "application/octet-stream");
        b.method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofByteArray(body));
        HttpResponse<String> r = http.send(b.build(), HttpResponse.BodyHandlers.ofString());
        Resp out = new Resp();
        out.status = r.statusCode();
        out.body = r.body();
        r.headers().map().forEach((k, v) -> out.headers.put(k.toLowerCase(), v.get(0)));
        return out;
    }

    static int rawStatus(String request) throws Exception {
        try (Socket s = new Socket("127.0.0.1", port)) {
            s.setSoTimeout(5000);
            OutputStream o = s.getOutputStream();
            try { o.write(request.getBytes(StandardCharsets.ISO_8859_1)); o.flush(); } catch (java.io.IOException ignored) { }
            String line = readLine(s.getInputStream());
            return line == null ? -1 : Integer.parseInt(line.split(" ")[1]);
        }
    }

    static String readLine(InputStream in) throws Exception {
        StringBuilder sb = new StringBuilder();
        int c;
        try {
            while ((c = in.read()) != -1 && c != '\n') if (c != '\r') sb.append((char) c);
        } catch (java.io.IOException e) { return sb.length() == 0 ? null : sb.toString(); }
        return sb.toString();
    }

    static String readAll(Socket s) throws Exception {
        java.io.ByteArrayOutputStream bo = new java.io.ByteArrayOutputStream();
        byte[] buf = new byte[2048];
        int n;
        try { while ((n = s.getInputStream().read(buf)) != -1) bo.write(buf, 0, n); } catch (java.io.IOException ignored) { }
        return bo.toString("UTF-8");
    }

    static String field(String json, String name) {
        Matcher m = Pattern.compile("\"" + name + "\"\\s*:\\s*(\"([^\"]*)\"|[-0-9]+)").matcher(json);
        return m.find() ? (m.group(2) != null ? m.group(2) : m.group(1)) : "";
    }

    static String q(String s) { return "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"") + "\""; }

    static void check(boolean cond, String label) {
        if (!cond) { System.out.println("[FAIL] " + label); System.exit(1); }
        passed++;
        System.out.println("[PASS] " + label);
    }
}
