package com.lanlink.security;

import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * Core crypto utility:
 * - PBKDF2WithHmacSHA256 (600,000 iterations per current OWASP guidance, 16-byte random salt;
 *   older hashes verify with their stored iteration count and are upgraded on next login)
 * - HMAC-SHA256 signed session tokens with constant-time verification
 * - SHA-256 / HMAC-SHA256 for the tamper-evident audit chain
 * - RFC 6238 TOTP (HMAC-SHA1, 6 digits, 30 s) for two-factor login
 */
public final class SecurityUtil {
    private static final SecureRandom RANDOM = new SecureRandom();
    public static final int PBKDF2_ITERATIONS = 600_000;
    private static final int KEY_LENGTH_BITS = 256;
    private static final char[] PASSWORD_ALPHABET =
            "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789".toCharArray();
    private static final String BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    private SecurityUtil() {}

    // ---------------------------------------------------------------- passwords

    public static String hashPassword(String plainPassword) {
        byte[] salt = new byte[16];
        RANDOM.nextBytes(salt);
        byte[] hash = pbkdf2(plainPassword.toCharArray(), salt, PBKDF2_ITERATIONS, KEY_LENGTH_BITS);
        return PBKDF2_ITERATIONS + ":" + Base64.getEncoder().encodeToString(salt)
                + ":" + Base64.getEncoder().encodeToString(hash);
    }

    public static boolean verifyPassword(String plainPassword, String storedHash) {
        if (plainPassword == null || storedHash == null) return false;
        String[] parts = storedHash.split(":");
        if (parts.length != 3) return false;
        try {
            int iterations = Integer.parseInt(parts[0]);
            if (iterations < 1000 || iterations > 5_000_000) return false;
            byte[] salt = Base64.getDecoder().decode(parts[1]);
            byte[] expected = Base64.getDecoder().decode(parts[2]);
            byte[] actual = pbkdf2(plainPassword.toCharArray(), salt, iterations, expected.length * 8);
            return MessageDigest.isEqual(expected, actual);
        } catch (Exception e) {
            return false;
        }
    }

    public static boolean needsRehash(String storedHash) {
        try {
            return Integer.parseInt(storedHash.split(":")[0]) < PBKDF2_ITERATIONS;
        } catch (Exception e) {
            return true;
        }
    }

    private static final class DummyHolder {
        static final String HASH = hashPassword("lanlink-dummy-password");
    }

    /** Burns the same CPU as a real verification so unknown accounts cannot be told apart by timing. */
    public static void burnVerify(String plainPassword) {
        verifyPassword(plainPassword == null ? "" : plainPassword, DummyHolder.HASH);
    }

    private static byte[] pbkdf2(char[] password, byte[] salt, int iterations, int keyBits) {
        try {
            PBEKeySpec spec = new PBEKeySpec(password, salt, iterations, keyBits);
            SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            return skf.generateSecret(spec).getEncoded();
        } catch (Exception e) {
            throw new IllegalStateException("PBKDF2WithHmacSHA256 unavailable in JVM", e);
        }
    }

    public static byte[] deriveKey(char[] secret, byte[] salt, int iterations) {
        return pbkdf2(secret, salt, iterations, KEY_LENGTH_BITS);
    }

    // ------------------------------------------------------------------ randoms

    public static byte[] generateRandomKey(int bytesLen) {
        byte[] key = new byte[bytesLen];
        RANDOM.nextBytes(key);
        return key;
    }

    public static String generateNonceHex(int bytesLen) {
        return toHex(generateRandomKey(bytesLen));
    }

    public static String randomPassword(int length) {
        StringBuilder sb = new StringBuilder(length);
        for (int i = 0; i < length; i++) sb.append(PASSWORD_ALPHABET[RANDOM.nextInt(PASSWORD_ALPHABET.length)]);
        return sb.toString();
    }

    // -------------------------------------------------------------------- HMAC

    public static String hmacSha256Hex(byte[] secretKey, String payload) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secretKey, "HmacSHA256"));
            return toHex(mac.doFinal(payload.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException("HmacSHA256 unavailable in JVM", e);
        }
    }

    public static boolean constantTimeEquals(String a, String b) {
        if (a == null || b == null) return false;
        return MessageDigest.isEqual(
                a.getBytes(StandardCharsets.UTF_8),
                b.getBytes(StandardCharsets.UTF_8));
    }

    public static String sha256Hex(String text) {
        return sha256Hex(text.getBytes(StandardCharsets.UTF_8));
    }

    public static String sha256Hex(byte[] data) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return toHex(md.digest(data));
        } catch (Exception e) {
            return "";
        }
    }

    // -------------------------------------------------------------------- TOTP

    public static String generateTotpSecret() {
        return base32Encode(generateRandomKey(20));
    }

    /** RFC 4226/6238 code for one counter value. */
    public static String totpCode(byte[] key, long counter, int digits) {
        try {
            byte[] msg = new byte[8];
            for (int i = 7; i >= 0; i--) { msg[i] = (byte) (counter & 0xFF); counter >>= 8; }
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(key, "HmacSHA1"));
            byte[] h = mac.doFinal(msg);
            int off = h[h.length - 1] & 0x0F;
            int bin = ((h[off] & 0x7F) << 24) | ((h[off + 1] & 0xFF) << 16)
                    | ((h[off + 2] & 0xFF) << 8) | (h[off + 3] & 0xFF);
            long mod = 1;
            for (int i = 0; i < digits; i++) mod *= 10;
            String s = Long.toString(bin % mod);
            while (s.length() < digits) s = "0" + s;
            return s;
        } catch (Exception e) {
            throw new IllegalStateException("HmacSHA1 unavailable in JVM", e);
        }
    }

    /**
     * Verifies a 6-digit TOTP code allowing +/-1 time step of clock drift.
     * @return the matched time step (use it as lastUsedStep to block replay) or -1 if invalid.
     */
    public static long verifyTotp(String base32Secret, String code, long lastUsedStep) {
        return verifyTotpAt(base32Secret, code, lastUsedStep, System.currentTimeMillis() / 1000L);
    }

    public static long verifyTotpAt(String base32Secret, String code, long lastUsedStep, long epochSeconds) {
        if (base32Secret == null || code == null || !code.matches("\\d{6}")) return -1;
        byte[] key = base32Decode(base32Secret);
        if (key.length == 0) return -1;
        long step = epochSeconds / 30L;
        long matched = -1;
        for (long s = step - 1; s <= step + 1; s++) {
            if (s <= lastUsedStep) continue;
            if (constantTimeEquals(totpCode(key, s, 6), code) && matched < 0) matched = s;
        }
        return matched;
    }

    public static String base32Encode(byte[] data) {
        StringBuilder sb = new StringBuilder();
        int buffer = 0, bits = 0;
        for (byte b : data) {
            buffer = (buffer << 8) | (b & 0xFF);
            bits += 8;
            while (bits >= 5) {
                sb.append(BASE32.charAt((buffer >> (bits - 5)) & 31));
                bits -= 5;
            }
        }
        if (bits > 0) sb.append(BASE32.charAt((buffer << (5 - bits)) & 31));
        return sb.toString();
    }

    public static byte[] base32Decode(String s) {
        String clean = s.trim().replace(" ", "").replace("=", "").toUpperCase();
        byte[] out = new byte[clean.length() * 5 / 8];
        int buffer = 0, bits = 0, idx = 0;
        for (int i = 0; i < clean.length(); i++) {
            int v = BASE32.indexOf(clean.charAt(i));
            if (v < 0) return new byte[0];
            buffer = (buffer << 5) | v;
            bits += 5;
            if (bits >= 8) {
                out[idx++] = (byte) ((buffer >> (bits - 8)) & 0xFF);
                bits -= 8;
            }
        }
        return out;
    }

    public static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) sb.append(String.format("%02x", b));
        return sb.toString();
    }
}
