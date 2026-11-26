package com.lanlink.service;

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
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;

import static com.lanlink.util.AppConstants.SESSION_TTL_MS;

/**
 * Core auth kernel (v1.1 hardened):
 * - PBKDF2-HMAC-SHA256 passwords (600k iterations, auto-upgrade of old hashes at login)
 * - Brute-force lockout keyed by ACCOUNT + SOURCE IP with escalating cool-downs, so a stranger can no longer
 *   lock the real admin out of their own account from another device
 * - Password hashing happens OUTSIDE shared locks (one login flood cannot stall the whole API)
 * - Unknown accounts burn the same CPU as real ones (no timing-based user enumeration)
 * - HMAC-SHA256 signed, IP-bound sessions with idle timeout and server-side revocation
 * - Optional TOTP two-factor (RFC 6238) with replay protection
 * - Random first-run admin password with forced change; legacy default password detected and force-rotated
 * - Short-lived IP-bound download tickets so session tokens never appear in URLs
 */
public class AuthService {
    public static final int MAX_FAILED_ATTEMPTS = 5;
    public static final long LOCKOUT_DURATION_MS = 5L * 60L * 1000L;      // first lock: 5 minutes
    public static final long MAX_LOCKOUT_MS = 30L * 60L * 1000L;          // escalates up to 30 minutes
    public static final long IDLE_TIMEOUT_MS = 30L * 60L * 1000L;         // 30 minutes
    public static final long TICKET_TTL_MS = 90_000L;                     // download tickets: 90 seconds
    private static final long FAILURE_WINDOW_MS = 15L * 60L * 1000L;
    private static final String LEGACY_DEFAULT_ADMIN_PASSWORD = "Admin@123";

    /** Security failure that carries an HTTP status and a machine-readable code. */
    public static class AuthException extends SecurityException {
        public final int status;
        public final String code;
        public AuthException(int status, String code, String message) {
            super(message);
            this.status = status;
            this.code = code;
        }
    }

    public static class Session {
        public final String token;
        public final String rollNumber;
        public final String boundIp;
        public final long expiresAt;
        public final long createdAt;
        public volatile long lastActiveAt;

        public Session(String token, String rollNumber, String boundIp, long expiresAt) {
            this.token = token;
            this.rollNumber = rollNumber;
            this.boundIp = boundIp;
            this.expiresAt = expiresAt;
            this.createdAt = System.currentTimeMillis();
            this.lastActiveAt = this.createdAt;
        }
    }

    public static final class Ticket {
        public final String rollNumber;
        public final String role;
        public final String fileName;
        public final String ip;
        final long expiresAt;
        Ticket(String rollNumber, String role, String fileName, String ip, long expiresAt) {
            this.rollNumber = rollNumber; this.role = role; this.fileName = fileName; this.ip = ip; this.expiresAt = expiresAt;
        }
    }

    private static final class Fail {
        int count;
        int strikes;
        long lockUntil;
        long lastAt;
    }

    private final File usersFile;
    private final AuditService audit;
    private final byte[] hmacSecret = SecurityUtil.generateRandomKey(32);

    private final Object usersLock = new Object();
    private final Map<String, UserAccount> users = new ConcurrentHashMap<String, UserAccount>();
    private final Map<String, Session> sessions = new ConcurrentHashMap<String, Session>();
    private final Map<String, Ticket> tickets = new ConcurrentHashMap<String, Ticket>();
    private final Map<String, String> pendingTotp = new ConcurrentHashMap<String, String>();

    private final Object failLock = new Object();
    private final Map<String, Fail> fails = new HashMap<String, Fail>();            // "ROLL|ip" -> state
    private final Map<String, Deque<Long>> ipFailures = new HashMap<String, Deque<Long>>();

    private volatile boolean bindIp = true;
    private volatile String inviteCode = "";
    private String bootstrapAdminPassword;

    public AuthService(File dataDir, AuditService audit) {
        this(dataDir, audit, System.getenv("LANLINK_ADMIN_PASSWORD"));
    }

    /** adminPasswordOverride: used for first-run admin creation instead of a random password (no forced change). */
    public AuthService(File dataDir, AuditService audit, String adminPasswordOverride) {
        if (!dataDir.exists()) dataDir.mkdirs();
        this.usersFile = new File(dataDir, "users.db");
        this.audit = audit;
        loadUsers();
        bootstrapAdmin(adminPasswordOverride);
        startJanitor();
    }

    // ------------------------------------------------------------------ settings

    public void setBindIp(boolean bind) { this.bindIp = bind; }
    public void setInviteCode(String code) { this.inviteCode = code == null ? "" : code.trim(); }
    public boolean isInviteRequired() { return !inviteCode.isEmpty(); }
    /** Non-null only on the run that created the admin with a random password. Print once, never persist. */
    public String getBootstrapAdminPassword() { return bootstrapAdminPassword; }

    private void bootstrapAdmin(String override) {
        UserAccount existing = users.get("ADMIN01");
        if (existing == null) {
            boolean provided = override != null && override.length() >= 8;
            String pw = provided ? override : SecurityUtil.randomPassword(16);
            UserAccount admin = new UserAccount("ADMIN01", "Hub Admin", SecurityUtil.hashPassword(pw), "ADMIN", false);
            admin.setMustChangePassword(!provided);
            users.put("ADMIN01", admin);
            saveUsers();
            if (!provided) bootstrapAdminPassword = pw;
            audit.log("SYSTEM", "DAEMON", "127.0.0.1", "ADMIN_CREATED",
                    provided ? "ADMIN01 created with operator-supplied password" : "ADMIN01 created with random one-time password (change required)");
        } else if (SecurityUtil.verifyPassword(LEGACY_DEFAULT_ADMIN_PASSWORD, existing.getPasswordHash())) {
            existing.setMustChangePassword(true);
            saveUsers();
            audit.log("SYSTEM", "DAEMON", "127.0.0.1", "DEFAULT_PASSWORD_DETECTED",
                    "ADMIN01 still uses the v1.0 default password; change is now mandatory at next login");
        }
    }

    // -------------------------------------------------------------- registration

    public UserAccount register(String rollNumber, String displayName, String password, String ip) {
        return register(rollNumber, displayName, password, null, ip);
    }

    public UserAccount register(String rollNumber, String displayName, String password, String invite, String ip) {
        if (!inviteCode.isEmpty() && (invite == null || !SecurityUtil.constantTimeEquals(inviteCode, invite.trim()))) {
            audit.log(rollNumber == null ? "-" : rollNumber, "GUEST", ip, "REGISTER_DENIED", "bad invite code");
            throw new IllegalArgumentException("A valid invite code from your class admin is required to register.");
        }
        if (rollNumber == null || !rollNumber.trim().matches("[A-Za-z0-9_-]{3,20}")) {
            throw new IllegalArgumentException("Roll number must be 3-20 letters, numbers, - or _.");
        }
        String name = displayName == null ? "" : displayName.trim().replaceAll("\\s+", " ");
        if (!name.matches("[\\p{L}\\p{N} .'-]{2,32}")) {
            throw new IllegalArgumentException("Display name must be 2-32 letters, numbers, spaces, . ' or -.");
        }
        String lower = name.toLowerCase();
        if (lower.contains("admin") || lower.contains("moderator") || lower.contains("system") || lower.equals("root")) {
            throw new IllegalArgumentException("That display name is reserved. Please choose your real name.");
        }
        String key = rollNumber.trim().toUpperCase();
        validateNewPassword(password, key);
        if (users.containsKey(key)) {
            throw new IllegalArgumentException("Roll number already registered. Please sign in.");
        }
        String hash = SecurityUtil.hashPassword(password); // expensive: deliberately outside any lock
        UserAccount acc = new UserAccount(key, name, hash, "MEMBER", false);
        synchronized (usersLock) {
            if (users.containsKey(key)) {
                throw new IllegalArgumentException("Roll number already registered. Please sign in.");
            }
            for (UserAccount u : users.values()) {
                if (u.getDisplayName().equalsIgnoreCase(name)) {
                    throw new IllegalArgumentException("That display name is already taken. Add your surname or initials.");
                }
            }
            users.put(key, acc);
            saveUsersLocked();
        }
        audit.log(key, "MEMBER", ip, "REGISTER", "New student account registered (" + acc.getDisplayName() + ")");
        return acc;
    }

    private static void validateNewPassword(String password, String roll) {
        if (password == null || password.length() < 8) {
            throw new IllegalArgumentException("Password must be at least 8 characters.");
        }
        if (password.length() > 128) {
            throw new IllegalArgumentException("Password is too long (max 128).");
        }
        if (password.equalsIgnoreCase(roll)) {
            throw new IllegalArgumentException("Password must not be your roll number.");
        }
    }

    // --------------------------------------------------------------------- login

    public Session login(String rollNumber, String password, String ip) {
        return login(rollNumber, password, null, ip);
    }

    public Session login(String rollNumber, String password, String otp, String ip) {
        if (rollNumber == null || password == null) {
            throw new AuthException(401, "BAD_CREDENTIALS", "Roll number and password are required.");
        }
        String key = rollNumber.trim().toUpperCase();
        String clientIp = (ip == null) ? "unknown" : ip;
        String lockKey = key + "|" + clientIp;
        long now = System.currentTimeMillis();

        synchronized (failLock) {
            Fail f = fails.get(lockKey);
            if (f != null && f.lockUntil > now) {
                long secsLeft = Math.max(1L, (f.lockUntil - now) / 1000L);
                audit.log(key, "LOCKED", clientIp, "LOGIN_BLOCKED", "Locked out from this device (" + secsLeft + "s remaining)");
                throw new AuthException(429, "LOCKED",
                        "Account temporarily locked on this device after failed logins. Retry in " + secsLeft + "s.");
            } else if (f != null && f.lockUntil != 0L && now >= f.lockUntil) {
                f.lockUntil = 0L;
                f.count = 0;
            }
        }

        UserAccount acc = users.get(key);
        boolean ok;
        if (acc == null) {
            SecurityUtil.burnVerify(password);
            ok = false;
        } else {
            ok = SecurityUtil.verifyPassword(password, acc.getPasswordHash()); // outside every lock
        }
        if (!ok) throw recordFailure(key, clientIp, lockKey, "Invalid credentials");

        if (acc.isTotpEnabled()) {
            if (otp == null || otp.trim().isEmpty()) {
                throw new AuthException(401, "OTP_REQUIRED", "Enter the 6-digit code from your authenticator app.");
            }
            long step = SecurityUtil.verifyTotp(acc.getTotpSecret(), otp.trim(), acc.getLastTotpStep());
            if (step < 0) throw recordFailure(key, clientIp, lockKey, "Invalid one-time code");
            acc.setLastTotpStep(step);
        }

        synchronized (failLock) {
            Fail f = fails.get(lockKey);
            if (f != null) { f.count = 0; f.lockUntil = 0L; f.strikes = 0; }
        }
        if (SecurityUtil.needsRehash(acc.getPasswordHash())) {
            acc.setPasswordHash(SecurityUtil.hashPassword(password));
            saveUsers();
        }

        long exp = now + SESSION_TTL_MS;
        String nonce = SecurityUtil.generateNonceHex(16);
        String payload = key + "." + exp + "." + nonce;
        String sig = SecurityUtil.hmacSha256Hex(hmacSecret, payload + "." + bindTarget(clientIp));
        String signedToken = payload + "." + sig;

        Session s = new Session(signedToken, key, clientIp, exp);
        sessions.put(signedToken, s);
        audit.log(key, acc.getRole(), clientIp, "LOGIN_OK",
                (bindIp ? "HMAC IP-bound session issued" : "HMAC session issued") + (acc.isTotpEnabled() ? " (2FA)" : ""));
        return s;
    }

    private String bindTarget(String ip) { return bindIp ? ip : "*"; }

    private AuthException recordFailure(String key, String ip, String lockKey, String why) {
        long now = System.currentTimeMillis();
        synchronized (failLock) {
            Fail f = fails.get(lockKey);
            if (f == null) { f = new Fail(); fails.put(lockKey, f); }
            if (f.lastAt > 0 && now - f.lastAt > 60L * 60L * 1000L) f.strikes = 0;
            f.lastAt = now;
            f.count++;
            Deque<Long> d = ipFailures.get(ip);
            if (d == null) { d = new ArrayDeque<Long>(); ipFailures.put(ip, d); }
            d.addLast(now);
            if (f.count >= MAX_FAILED_ATTEMPTS) {
                f.strikes++;
                long dur = Math.min(MAX_LOCKOUT_MS, LOCKOUT_DURATION_MS << Math.min(f.strikes - 1, 4));
                f.lockUntil = now + dur;
                f.count = 0;
                audit.log(key, "UNKNOWN", ip, "ACCOUNT_LOCKED",
                        MAX_FAILED_ATTEMPTS + " consecutive failures from this device - locked for " + (dur / 60000L) + " min");
                return new AuthException(429, "LOCKED",
                        "Too many failed attempts. Locked on this device for " + (dur / 60000L) + " minutes.");
            }
            audit.log(key, "UNKNOWN", ip, "LOGIN_FAILED",
                    why + " (attempt " + f.count + "/" + MAX_FAILED_ATTEMPTS + ")");
        }
        return new AuthException(401, "BAD_CREDENTIALS", "Invalid roll number, password or code.");
    }

    public void logout(String token, String ip) {
        if (token == null) return;
        Session s = sessions.remove(token.trim());
        if (s != null) {
            UserAccount acc = users.get(s.rollNumber);
            audit.log(s.rollNumber, acc != null ? acc.getRole() : "MEMBER", ip, "LOGOUT", "Session revoked");
        }
    }

    public UserAccount authenticate(String token, String requestIp) {
        if (token == null || token.trim().isEmpty()) return null;
        String trimmed = token.trim();
        Session s = sessions.get(trimmed);
        if (s == null) return null;

        long now = System.currentTimeMillis();
        if (now > s.expiresAt || (now - s.lastActiveAt) > IDLE_TIMEOUT_MS) {
            sessions.remove(trimmed);
            return null;
        }
        String reqIp = (requestIp == null) ? "unknown" : requestIp;
        if (bindIp && !s.boundIp.equals(reqIp)) {
            audit.log(s.rollNumber, "ALERT", reqIp, "SESSION_HIJACK_BLOCKED",
                    "Token bound to " + s.boundIp + " used from " + reqIp);
            return null;
        }
        String[] parts = trimmed.split("\\.");
        if (parts.length != 4) return null;
        String expectedSig = SecurityUtil.hmacSha256Hex(
                hmacSecret, parts[0] + "." + parts[1] + "." + parts[2] + "." + bindTarget(s.boundIp));
        if (!SecurityUtil.constantTimeEquals(expectedSig, parts[3])) return null;

        s.lastActiveAt = now;
        return users.get(s.rollNumber);
    }

    // ----------------------------------------------------------- password change

    public void changePassword(UserAccount user, String oldPassword, String newPassword, String currentToken, String ip) {
        if (user == null) throw new SecurityException("Not signed in.");
        validateNewPassword(newPassword, user.getRollNumber());
        String lockKey = user.getRollNumber() + "|" + (ip == null ? "unknown" : ip);
        synchronized (failLock) {
            Fail f = fails.get(lockKey);
            if (f != null && f.lockUntil > System.currentTimeMillis()) {
                throw new AuthException(429, "LOCKED", "Too many wrong attempts. Try again later.");
            }
        }
        if (!SecurityUtil.verifyPassword(oldPassword == null ? "" : oldPassword, user.getPasswordHash())) {
            throw recordFailure(user.getRollNumber(), ip, lockKey, "Wrong current password on password change");
        }
        if (SecurityUtil.verifyPassword(newPassword, user.getPasswordHash())) {
            throw new IllegalArgumentException("New password must be different from the current one.");
        }
        user.setPasswordHash(SecurityUtil.hashPassword(newPassword));
        user.setMustChangePassword(false);
        saveUsers();
        int revoked = 0;
        for (Iterator<Map.Entry<String, Session>> it = sessions.entrySet().iterator(); it.hasNext();) {
            Map.Entry<String, Session> e = it.next();
            if (e.getValue().rollNumber.equals(user.getRollNumber()) && !e.getKey().equals(currentToken)) {
                it.remove();
                revoked++;
            }
        }
        audit.log(user.getRollNumber(), user.getRole(), ip, "PASSWORD_CHANGED",
                "Password updated; " + revoked + " other session(s) revoked");
    }

    // ----------------------------------------------------------------------- 2FA

    /** Starts TOTP enrolment. Nothing is enforced until confirmTotp() succeeds. */
    public String[] beginTotpSetup(UserAccount user) {
        String secret = SecurityUtil.generateTotpSecret();
        pendingTotp.put(user.getRollNumber(), secret);
        String uri = "otpauth://totp/LanLink:" + user.getRollNumber()
                + "?secret=" + secret + "&issuer=LanLink&algorithm=SHA1&digits=6&period=30";
        return new String[] { secret, uri };
    }

    public void confirmTotp(UserAccount user, String code, String ip) {
        String secret = pendingTotp.get(user.getRollNumber());
        if (secret == null) throw new IllegalArgumentException("Start 2FA setup first.");
        long step = SecurityUtil.verifyTotp(secret, code == null ? "" : code.trim(), -1L);
        if (step < 0) throw new IllegalArgumentException("That code is not valid. Check your phone's clock and try again.");
        user.setTotp(secret, true);
        user.setLastTotpStep(step);
        pendingTotp.remove(user.getRollNumber());
        saveUsers();
        audit.log(user.getRollNumber(), user.getRole(), ip, "TOTP_ENABLED", "Two-factor authentication enabled");
    }

    public void disableTotp(UserAccount user, String password, String code, String ip) {
        if (!user.isTotpEnabled()) return;
        if (!SecurityUtil.verifyPassword(password == null ? "" : password, user.getPasswordHash())) {
            throw new SecurityException("Wrong password.");
        }
        long step = SecurityUtil.verifyTotp(user.getTotpSecret(), code == null ? "" : code.trim(), user.getLastTotpStep());
        if (step < 0) throw new SecurityException("Wrong authenticator code.");
        user.setTotp("", false);
        saveUsers();
        audit.log(user.getRollNumber(), user.getRole(), ip, "TOTP_DISABLED", "Two-factor authentication disabled");
    }

    public void adminResetTotp(UserAccount actor, String targetRoll, String ip) {
        if (!"ADMIN".equals(actor.getRole())) throw new SecurityException("Only Admin can reset 2FA.");
        UserAccount t = requireUser(targetRoll);
        t.setTotp("", false);
        saveUsers();
        revokeSessionsFor(t.getRollNumber());
        audit.log(actor.getRollNumber(), actor.getRole(), ip, "TOTP_RESET", t.getRollNumber());
    }

    // ----------------------------------------------------------- admin / RBAC

    public void setUserMuted(UserAccount actor, String targetRoll, boolean muted, String ip) {
        if (!actor.isModeratorOrAdmin()) throw new SecurityException("Moderator or Admin role required.");
        UserAccount target = requireUser(targetRoll);
        if ("ADMIN".equals(target.getRole())) throw new SecurityException("Cannot mute an Admin.");
        target.setMuted(muted);
        saveUsers();
        audit.log(actor.getRollNumber(), actor.getRole(), ip, muted ? "MUTE_USER" : "UNMUTE_USER", target.getRollNumber());
    }

    public void setUserRole(UserAccount actor, String targetRoll, String newRole, String ip) {
        if (!"ADMIN".equals(actor.getRole())) throw new SecurityException("Only Admin can change roles.");
        UserAccount target = requireUser(targetRoll);
        if ("ADMIN01".equals(target.getRollNumber())) throw new SecurityException("Cannot modify primary Admin.");
        String r = (newRole == null) ? "MEMBER" : newRole.trim().toUpperCase();
        if (!"MODERATOR".equals(r) && !"MEMBER".equals(r)) {
            throw new IllegalArgumentException("Role must be MODERATOR or MEMBER.");
        }
        target.setRole(r);
        saveUsers();
        audit.log(actor.getRollNumber(), actor.getRole(), ip, "ROLE_CHANGE", target.getRollNumber() + " -> " + r);
    }

    /** Clears brute-force lockouts for an account (all devices). */
    public int unlockAccount(UserAccount actor, String targetRoll, String ip) {
        if (!actor.isModeratorOrAdmin()) throw new SecurityException("Moderator or Admin role required.");
        String key = targetRoll == null ? "" : targetRoll.trim().toUpperCase();
        int cleared = 0;
        synchronized (failLock) {
            for (Iterator<Map.Entry<String, Fail>> it = fails.entrySet().iterator(); it.hasNext();) {
                if (it.next().getKey().startsWith(key + "|")) { it.remove(); cleared++; }
            }
        }
        audit.log(actor.getRollNumber(), actor.getRole(), ip, "ACCOUNT_UNLOCKED", key + " (" + cleared + " entries)");
        return cleared;
    }

    public int revokeSessions(UserAccount actor, String targetRoll, String ip) {
        if (!actor.isModeratorOrAdmin()) throw new SecurityException("Moderator or Admin role required.");
        UserAccount t = requireUser(targetRoll);
        if ("ADMIN".equals(t.getRole()) && !"ADMIN".equals(actor.getRole())) {
            throw new SecurityException("Only an Admin can revoke an Admin's sessions.");
        }
        int n = revokeSessionsFor(t.getRollNumber());
        audit.log(actor.getRollNumber(), actor.getRole(), ip, "SESSIONS_REVOKED", t.getRollNumber() + " (" + n + ")");
        return n;
    }

    private int revokeSessionsFor(String roll) {
        int n = 0;
        for (Iterator<Map.Entry<String, Session>> it = sessions.entrySet().iterator(); it.hasNext();) {
            if (it.next().getValue().rollNumber.equals(roll)) { it.remove(); n++; }
        }
        return n;
    }

    private UserAccount requireUser(String roll) {
        String key = roll == null ? "" : roll.trim().toUpperCase();
        UserAccount u = users.get(key);
        if (u == null) throw new IllegalArgumentException("User not found: " + key);
        return u;
    }

    public List<UserAccount> listUsers() {
        List<UserAccount> list = new ArrayList<UserAccount>(users.values());
        Collections.sort(list, new Comparator<UserAccount>() {
            @Override
            public int compare(UserAccount a, UserAccount b) { return a.getRollNumber().compareTo(b.getRollNumber()); }
        });
        return list;
    }

    /** Live security snapshot for the admin dashboard. */
    public String securityJson() {
        long now = System.currentTimeMillis();
        List<String> sess = new ArrayList<String>();
        for (Session s : sessions.values()) {
            sess.add("{\"rollNumber\":" + JsonUtil.str(s.rollNumber) + ",\"ip\":" + JsonUtil.str(s.boundIp)
                    + ",\"createdAt\":" + s.createdAt + ",\"lastActiveAt\":" + s.lastActiveAt + "}");
        }
        List<String> locked = new ArrayList<String>();
        List<String> byIp = new ArrayList<String>();
        synchronized (failLock) {
            for (Map.Entry<String, Fail> e : fails.entrySet()) {
                if (e.getValue().lockUntil > now) {
                    int bar = e.getKey().indexOf('|');
                    locked.add("{\"rollNumber\":" + JsonUtil.str(e.getKey().substring(0, bar))
                            + ",\"ip\":" + JsonUtil.str(e.getKey().substring(bar + 1))
                            + ",\"secondsLeft\":" + ((e.getValue().lockUntil - now) / 1000L) + "}");
                }
            }
            for (Map.Entry<String, Deque<Long>> e : ipFailures.entrySet()) {
                int c = 0;
                for (Long t : e.getValue()) if (now - t <= FAILURE_WINDOW_MS) c++;
                if (c > 0) byIp.add("{\"ip\":" + JsonUtil.str(e.getKey()) + ",\"count\":" + c + "}");
            }
        }
        int totp = 0;
        for (UserAccount u : users.values()) if (u.isTotpEnabled()) totp++;
        return "{\"sessions\":" + JsonUtil.array(sess) + ",\"locked\":" + JsonUtil.array(locked)
                + ",\"failedByIp\":" + JsonUtil.array(byIp)
                + ",\"users\":" + users.size() + ",\"totpEnabled\":" + totp
                + ",\"bindIp\":" + bindIp + "}";
    }

    // ----------------------------------------------------------- download tickets

    public String issueTicket(UserAccount user, String fileName, String ip) {
        String t = SecurityUtil.generateNonceHex(24);
        tickets.put(t, new Ticket(user.getRollNumber(), user.getRole(), fileName, ip == null ? "unknown" : ip,
                System.currentTimeMillis() + TICKET_TTL_MS));
        return t;
    }

    /** Valid for 90 s from the same IP. (Android's WebView + DownloadManager may fetch the URL twice.) */
    public Ticket redeemTicket(String ticket, String ip) {
        if (ticket == null) return null;
        Ticket t = tickets.get(ticket);
        if (t == null) return null;
        if (System.currentTimeMillis() > t.expiresAt) { tickets.remove(ticket); return null; }
        if (!t.ip.equals(ip == null ? "unknown" : ip)) return null;
        return t;
    }

    // -------------------------------------------------------------- persistence

    private void loadUsers() {
        for (String line : AtomicFiles.readLines(usersFile)) {
            if (line.trim().isEmpty()) continue;
            UserAccount u = UserAccount.fromStorageLine(line);
            if (u != null) users.put(u.getRollNumber(), u);
        }
    }

    private void saveUsers() {
        synchronized (usersLock) { saveUsersLocked(); }
    }

    private void saveUsersLocked() {
        List<String> lines = new ArrayList<String>();
        for (UserAccount u : users.values()) lines.add(u.toStorageLine());
        AtomicFiles.writeLinesOrWarn(usersFile, lines);
    }

    // ------------------------------------------------------------------ janitor

    private void startJanitor() {
        ScheduledExecutorService ex = Executors.newSingleThreadScheduledExecutor(new ThreadFactory() {
            @Override
            public Thread newThread(Runnable r) {
                Thread t = new Thread(r, "LanLink-Auth-Janitor");
                t.setDaemon(true);
                return t;
            }
        });
        ex.scheduleWithFixedDelay(new Runnable() {
            @Override
            public void run() {
                try { purgeExpired(); } catch (RuntimeException ignored) { }
            }
        }, 60, 60, TimeUnit.SECONDS);
    }

    /** Evicts expired sessions, tickets, stale failure records (keeps memory bounded). */
    public void purgeExpired() {
        long now = System.currentTimeMillis();
        for (Iterator<Session> it = sessions.values().iterator(); it.hasNext();) {
            Session s = it.next();
            if (now > s.expiresAt || now - s.lastActiveAt > IDLE_TIMEOUT_MS) it.remove();
        }
        for (Iterator<Ticket> it = tickets.values().iterator(); it.hasNext();) {
            if (now > it.next().expiresAt) it.remove();
        }
        synchronized (failLock) {
            for (Iterator<Fail> it = fails.values().iterator(); it.hasNext();) {
                Fail f = it.next();
                if (f.lockUntil < now && now - f.lastAt > 60L * 60L * 1000L) it.remove();
            }
            for (Iterator<Deque<Long>> it = ipFailures.values().iterator(); it.hasNext();) {
                Deque<Long> d = it.next();
                while (!d.isEmpty() && now - d.peekFirst() > FAILURE_WINDOW_MS) d.pollFirst();
                if (d.isEmpty()) it.remove();
            }
        }
    }

    public int activeSessionCount() { return sessions.size(); }
}
