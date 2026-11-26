package com.lanlink.security;

import com.lanlink.model.UserAccount;
import com.lanlink.service.AuthService;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.List;

/** Core security suite: hashing, lockout isolation, session binding, RBAC, TOTP, tickets, audit chain. */
public class CoreSecurityTest {
    static int passed = 0;

    public static void main(String[] args) throws Exception {
        File tmp = Files.createTempDirectory("lanlink_core").toFile();
        AuditService audit = new AuditService(tmp);
        AuthService auth = new AuthService(tmp, audit, "TestAdmin#2026");

        // --- PBKDF2
        String h = SecurityUtil.hashPassword("Correct-Horse-9");
        check(SecurityUtil.verifyPassword("Correct-Horse-9", h) && !SecurityUtil.verifyPassword("wrong", h), "PBKDF2 verify accepts right, rejects wrong");
        check(h.contains("600000"), "New hashes use 600k iterations");
        check(!SecurityUtil.needsRehash(h), "Fresh hash needs no rehash");

        // --- registration rules
        auth.register("2025CSE01", "Rishi Test", "StrongPass123", "10.0.0.10");
        check(throwsSec(() -> auth.register("2025CSE09", "Short Pw", "short", "10.0.0.10")), "Passwords under 8 chars rejected");
        check(throwsSec(() -> auth.register("2025CSE08", "Admin Fake", "StrongPass123", "10.0.0.10")), "Display name containing 'admin' rejected");
        check(throwsSec(() -> auth.register("2025CSE07", "Rishi Test", "StrongPass123", "10.0.0.10")), "Duplicate display name rejected");

        // --- lockout keyed by account + IP
        check(throwsSec(() -> auth.login("2025CSE01", "WrongPass1", "10.0.0.10")), "Wrong password rejected");
        for (int i = 0; i < 5; i++) { try { auth.login("2025CSE01", "Bad" + i + "xxxx", "10.0.0.66"); } catch (SecurityException ignored) { } }
        boolean locked = false;
        try { auth.login("2025CSE01", "StrongPass123", "10.0.0.66"); } catch (AuthService.AuthException e) { locked = e.status == 429; }
        check(locked, "Attacker IP locked out even with the CORRECT password");
        check(auth.login("2025CSE01", "StrongPass123", "10.0.0.10") != null, "Victim on a different IP is NOT locked out (no lockout DoS)");

        // --- sessions bound to IP
        AuthService.Session s = auth.login("ADMIN01", "TestAdmin#2026", "10.0.0.192");
        check(auth.authenticate(s.token, "10.0.0.192") != null, "Token accepted from bound IP");
        check(auth.authenticate(s.token, "10.0.0.99") == null, "Stolen token rejected from another IP");
        check(auth.authenticate(s.token + "x", "10.0.0.192") == null, "Tampered token rejected");

        // --- RBAC
        auth.register("2025CSE02", "Regular Student", "StudentPass1", "10.0.0.22");
        UserAccount stu = auth.authenticate(auth.login("2025CSE02", "StudentPass1", "10.0.0.22").token, "10.0.0.22");
        check(throwsSec(() -> auth.setUserMuted(stu, "2025CSE01", true, "10.0.0.22")), "Member cannot mute");
        check(throwsSec(() -> auth.setUserRole(stu, "2025CSE01", "ADMIN", "10.0.0.22")), "Member cannot change roles");
        check(throwsSec(() -> auth.unlockAccount(stu, "2025CSE01", "10.0.0.22")), "Member cannot unlock accounts");

        // --- revoke sessions
        UserAccount admin = auth.authenticate(s.token, "10.0.0.192");
        AuthService.Session s2 = auth.login("2025CSE02", "StudentPass1", "10.0.0.22");
        auth.revokeSessions(admin, "2025CSE02", "10.0.0.192");
        check(auth.authenticate(s2.token, "10.0.0.22") == null, "Admin revoke kills the user's sessions");

        // --- change password
        AuthService.Session s3 = auth.login("2025CSE02", "StudentPass1", "10.0.0.22");
        UserAccount stu2 = auth.authenticate(s3.token, "10.0.0.22");
        auth.changePassword(stu2, "StudentPass1", "BrandNew#Pass9", s3.token, "10.0.0.22");
        check(throwsSec(() -> auth.login("2025CSE02", "StudentPass1", "10.0.0.22")), "Old password no longer works");
        check(auth.login("2025CSE02", "BrandNew#Pass9", "10.0.0.22") != null, "New password works");

        // --- RFC 6238 vector (SHA1, T=59)
        byte[] k = "12345678901234567890".getBytes(StandardCharsets.US_ASCII);
        check("94287082".equals(SecurityUtil.totpCode(k, 59L / 30L, 8)), "RFC 6238 test vector (8 digits) matches");
        check("287082".equals(SecurityUtil.totpCode(k, 59L / 30L, 6)), "RFC 6238 test vector (6 digits) matches");
        String b32 = SecurityUtil.base32Encode(k);
        check(SecurityUtil.verifyTotpAt(b32, "287082", -1, 59L) == 1L, "verifyTotp returns the matched step");
        check(SecurityUtil.verifyTotpAt(b32, "287082", 1L, 59L) == -1L, "Replay of an already used step is rejected");

        // --- TOTP login flow
        UserAccount t = auth.authenticate(auth.login("2025CSE01", "StrongPass123", "10.0.0.10").token, "10.0.0.10");
        String[] setup = auth.beginTotpSetup(t);
        long now = System.currentTimeMillis() / 1000L;
        String code = SecurityUtil.totpCode(SecurityUtil.base32Decode(setup[0]), now / 30L, 6);
        auth.confirmTotp(t, code, "10.0.0.10");
        boolean otpRequired = false;
        try { auth.login("2025CSE01", "StrongPass123", "10.0.0.10"); } catch (AuthService.AuthException e) { otpRequired = "OTP_REQUIRED".equals(e.code); }
        check(otpRequired, "With 2FA on, password alone is not enough");
        String code2 = SecurityUtil.totpCode(SecurityUtil.base32Decode(setup[0]), now / 30L + 1, 6);
        check(auth.login("2025CSE01", "StrongPass123", code2, "10.0.0.10") != null, "Password + valid next-step code logs in");
        check(throwsSec(() -> auth.login("2025CSE01", "StrongPass123", code2, "10.0.0.10")), "Same code cannot be replayed");
        auth.adminResetTotp(admin, "2025CSE01", "10.0.0.192");
        check(auth.login("2025CSE01", "StrongPass123", "10.0.0.10") != null, "Admin 2FA reset restores password-only login");

        // --- tickets
        String ticket = auth.issueTicket(admin, "a.txt", "10.0.0.192");
        check(auth.redeemTicket(ticket, "10.0.0.192") != null, "Ticket valid from the issuing IP");
        check(auth.redeemTicket(ticket, "10.0.0.77") == null, "Ticket rejected from another IP");
        check(auth.redeemTicket("bogus", "10.0.0.192") == null, "Unknown ticket rejected");

        // --- bootstrap admin
        AuthService randomAuth = new AuthService(Files.createTempDirectory("lanlink_boot").toFile(), new AuditService(Files.createTempDirectory("lanlink_boot2").toFile()), null);
        String boot = randomAuth.getBootstrapAdminPassword();
        check(boot != null && boot.length() >= 12 && !"Admin@123".equals(boot), "First-run admin gets a random password");
        UserAccount bootAdmin = randomAuth.authenticate(randomAuth.login("ADMIN01", boot, "10.0.0.1").token, "10.0.0.1");
        check(bootAdmin.isMustChangePassword(), "Random admin password must be changed at first login");

        // --- audit chain
        AuditService.IntegrityReport ok = audit.verifyIntegrity();
        check(ok.valid && ok.entriesChecked >= 8, "Audit chain intact (" + ok.entriesChecked + " entries)");
        File log = new File(tmp, "audit.log");
        byte[] orig = Files.readAllBytes(log.toPath());
        String content = new String(orig, StandardCharsets.UTF_8);

        Files.write(log.toPath(), content.replace("LOGIN_OK", "LOGIN_XX").getBytes(StandardCharsets.UTF_8));
        AuditService.IntegrityReport bad = audit.verifyIntegrity();
        check(!bad.valid && bad.tamperedLine > 0, "Edited entry detected at line " + bad.tamperedLine);

        Files.write(log.toPath(), orig);
        check(audit.verifyIntegrity().valid, "Restoring the original file verifies again");
        List<String> lines = Files.readAllLines(log.toPath(), StandardCharsets.UTF_8);
        StringBuilder trunc = new StringBuilder();
        for (int i = 0; i < lines.size() - 2; i++) trunc.append(lines.get(i)).append('\n');
        Files.write(log.toPath(), trunc.toString().getBytes(StandardCharsets.UTF_8));
        AuditService.IntegrityReport tr = audit.verifyIntegrity();
        check(!tr.valid, "Truncating the log tail is detected via the signed head anchor (" + tr.reason + ")");

        // forged chain: attacker rewrites the whole log (no key) with a plain SHA-256 chain
        StringBuilder forged = new StringBuilder();
        String prev = AuditService.GENESIS_HASH;
        for (int i = 0; i < 5; i++) {
            String body = i + "|2026-01-01T00:00:00Z|X|Y|1.1.1.1|FAKE|forged";
            prev = SecurityUtil.sha256Hex(prev + body);
            forged.append(body).append('|').append(prev).append('\n');
        }
        Files.write(log.toPath(), forged.toString().getBytes(StandardCharsets.UTF_8));
        check(!audit.verifyIntegrity().valid, "A forged unkeyed chain does not verify");
        Files.write(log.toPath(), orig);
        File keys = new File(tmp, "keys");
        check(keys.isDirectory(), "Audit key lives in a separate keys directory");

        System.out.println("\nALL " + passed + " CORE SECURITY CHECKS PASSED");
    }

    interface Action { void run() throws Exception; }

    static boolean throwsSec(Action a) {
        try { a.run(); return false; } catch (SecurityException | IllegalArgumentException e) { return true; } catch (Exception e) { return false; }
    }

    static void check(boolean cond, String label) {
        if (!cond) { System.out.println("[FAIL] " + label); System.exit(1); }
        passed++;
        System.out.println("[PASS] " + label);
    }
}
