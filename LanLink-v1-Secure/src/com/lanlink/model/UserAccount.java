package com.lanlink.model;

import com.lanlink.util.JsonUtil;

/**
 * Registered campus user account with role-based access control, mute flag and optional TOTP 2FA.
 */
public class UserAccount {
    private final String rollNumber;
    private final String displayName;
    private volatile String passwordHash;
    private volatile String role; // ADMIN, MODERATOR, MEMBER
    private volatile boolean muted;
    private volatile String totpSecret = "";
    private volatile boolean totpEnabled;
    private volatile boolean mustChangePassword;
    private volatile long lastTotpStep = -1L; // replay guard (in-memory)

    public UserAccount(String rollNumber, String displayName, String passwordHash, String role, boolean muted) {
        this.rollNumber = rollNumber.toUpperCase().trim();
        this.displayName = displayName.trim();
        this.passwordHash = passwordHash;
        this.role = role;
        this.muted = muted;
    }

    public String getRollNumber() { return rollNumber; }
    public String getDisplayName() { return displayName; }
    public String getPasswordHash() { return passwordHash; }
    public void setPasswordHash(String h) { this.passwordHash = h; }
    public String getRole() { return role; }
    public boolean isMuted() { return muted; }
    public void setMuted(boolean muted) { this.muted = muted; }
    public void setRole(String role) { this.role = role; }
    public String getTotpSecret() { return totpSecret; }
    public boolean isTotpEnabled() { return totpEnabled; }
    public void setTotp(String secret, boolean enabled) {
        this.totpSecret = secret == null ? "" : secret;
        this.totpEnabled = enabled && !this.totpSecret.isEmpty();
        this.lastTotpStep = -1L;
    }
    public boolean isMustChangePassword() { return mustChangePassword; }
    public void setMustChangePassword(boolean v) { this.mustChangePassword = v; }
    public long getLastTotpStep() { return lastTotpStep; }
    public void setLastTotpStep(long s) { this.lastTotpStep = s; }

    public boolean isModeratorOrAdmin() {
        return "ADMIN".equals(role) || "MODERATOR".equals(role);
    }

    public String toPublicJson() {
        return "{"
                + "\"rollNumber\":\"" + JsonUtil.escape(rollNumber) + "\","
                + "\"displayName\":\"" + JsonUtil.escape(displayName) + "\","
                + "\"role\":\"" + JsonUtil.escape(role) + "\","
                + "\"muted\":" + muted + ","
                + "\"totpEnabled\":" + totpEnabled + ","
                + "\"mustChangePassword\":" + mustChangePassword
                + "}";
    }

    /** roll|name|hash|role|muted|totpSecret|totpEnabled|mustChange  (v1.0 lines have only the first five fields). */
    public String toStorageLine() {
        return rollNumber + "|" + displayName.replace("|", "/").replace("\n", " ").replace("\r", " ")
                + "|" + passwordHash + "|" + role + "|" + muted
                + "|" + totpSecret + "|" + totpEnabled + "|" + mustChangePassword;
    }

    public static UserAccount fromStorageLine(String line) {
        String[] p = line.split("\\|", 8);
        if (p.length < 5) return null;
        UserAccount u = new UserAccount(p[0], p[1], p[2], p[3], Boolean.parseBoolean(p[4]));
        if (p.length >= 7) u.setTotp(p[5], Boolean.parseBoolean(p[6]));
        if (p.length >= 8) u.setMustChangePassword(Boolean.parseBoolean(p[7]));
        return u;
    }
}
