package com.lanlink.security;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.EOFException;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermission;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.Set;

/**
 * AES-256-GCM vault encryption.
 *
 * <b>LLV2 (current, streamable)</b>: "LLV2" | 8-byte random nonce prefix | chunks. Every 64 KiB chunk
 * is its own GCM message (nonce = prefix || chunk index, AAD = magic || finalFlag), so a download can
 * be streamed to the client chunk-by-chunk while each chunk is authenticated BEFORE any of its bytes
 * are released. Reordering, dropping or truncating chunks fails authentication.
 *
 * <b>LLV1 (legacy, v1.0)</b>: single GCM message; still readable so old vaults migrate automatically.
 *
 * The 256-bit master key lives in the keys directory (not next to the data) and can additionally be
 * wrapped with a passphrase (PBKDF2 + AES-GCM) so a copied key file alone is useless.
 */
public final class FileCryptoUtil {
    private static final byte[] MAGIC_V1 = new byte[] { 'L', 'L', 'V', '1' };
    private static final byte[] MAGIC_V2 = new byte[] { 'L', 'L', 'V', '2' };
    private static final byte[] MAGIC_KEY = new byte[] { 'L', 'L', 'K', '2' };
    private static final String KEY_FILE = "lanlink.vault.masterkey";
    public static final int CHUNK_BYTES = 64 * 1024;
    private static final int PREFIX_BYTES = 8;
    private static final int NONCE_BYTES = 12;
    private static final int TAG_BYTES = 16;
    private static final int TAG_BITS = 128;
    private static final int KEY_BYTES = 32;
    private static final int KEK_ITERATIONS = 310_000;
    private static final int WRAPPED_KEY_LENGTH = 4 + 16 + NONCE_BYTES + KEY_BYTES + TAG_BYTES;

    private final SecretKeySpec key;
    private final SecureRandom random = new SecureRandom();

    /** Key next to the data (tests / legacy). */
    public FileCryptoUtil(File dataDir) throws IOException {
        this(dataDir, dataDir, null);
    }

    public FileCryptoUtil(File dataDir, File keysDir, char[] passphrase) throws IOException {
        if (!dataDir.exists() && !dataDir.mkdirs() && !dataDir.isDirectory()) {
            throw new IOException("Unable to create data directory for vault key.");
        }
        if (!keysDir.exists() && !keysDir.mkdirs() && !keysDir.isDirectory()) {
            throw new IOException("Unable to create keys directory for vault key.");
        }
        this.key = new SecretKeySpec(loadOrCreateKey(dataDir, keysDir, passphrase), "AES");
    }

    /** Size of the LLV2 object for a given plaintext length. */
    public static long encryptedLength(long plainBytes) {
        long chunks = Math.max(1L, (plainBytes + CHUNK_BYTES - 1) / CHUNK_BYTES);
        return MAGIC_V2.length + PREFIX_BYTES + plainBytes + chunks * TAG_BYTES;
    }

    // ------------------------------------------------------------------ encrypt

    /** Encrypts exactly expectedLength bytes (LLV2) and feeds the plaintext to digest (may be null). */
    public void encrypt(InputStream input, OutputStream output, MessageDigest digest,
                        long expectedLength) throws IOException {
        byte[] prefix = new byte[PREFIX_BYTES];
        random.nextBytes(prefix);
        try {
            output.write(MAGIC_V2);
            output.write(prefix);
            byte[] buffer = new byte[CHUNK_BYTES];
            long remaining = expectedLength;
            int index = 0;
            do {
                int want = (int) Math.min((long) CHUNK_BYTES, remaining);
                int got = 0;
                while (got < want) {
                    int n = input.read(buffer, got, want - got);
                    if (n < 0) throw new EOFException("Upload ended before Content-Length bytes were received.");
                    got += n;
                }
                if (digest != null && want > 0) digest.update(buffer, 0, want);
                boolean last = (remaining - want) == 0L;
                Cipher cipher = chunkCipher(Cipher.ENCRYPT_MODE, prefix, index, last);
                output.write(cipher.doFinal(buffer, 0, want));
                remaining -= want;
                index++;
            } while (remaining > 0L);
            output.flush();
        } catch (GeneralSecurityException e) {
            throw new IOException("Unable to encrypt vault upload.", e);
        }
    }

    // ------------------------------------------------------------------ decrypt

    /**
     * Streams the decrypted plaintext of an LLV2 object to out. Each chunk is authenticated before it is
     * written. Legacy LLV1 objects are also accepted (their single tag is only verified at the very end, so
     * only decrypt them to a private temp file, never directly to a client).
     * @return plaintext length
     */
    public long decryptTo(File encryptedFile, OutputStream out, MessageDigest digest) throws IOException {
        try (InputStream in = new BufferedInputStream(new FileInputStream(encryptedFile), CHUNK_BYTES)) {
            byte[] magic = readN(in, 4);
            if (Arrays.equals(magic, MAGIC_V2)) return decryptV2(in, out, digest);
            if (Arrays.equals(magic, MAGIC_V1)) return decryptV1(in, out, digest);
            throw new IOException("Invalid vault file header.");
        } catch (EOFException e) {
            throw new IOException("Truncated vault file.", e);
        }
    }

    /** Decrypt to a private staging file; returns SHA-256 of plaintext. Deletes the staging file on failure. */
    public byte[] decrypt(File encryptedFile, File plaintextFile) throws IOException {
        MessageDigest digest = sha256();
        try (OutputStream output = new BufferedOutputStream(new FileOutputStream(plaintextFile))) {
            decryptTo(encryptedFile, output, digest);
            output.flush();
            return digest.digest();
        } catch (IOException | RuntimeException e) {
            deleteQuietly(plaintextFile);
            throw e;
        }
    }

    private long decryptV2(InputStream in, OutputStream out, MessageDigest digest) throws IOException {
        byte[] prefix = readN(in, PREFIX_BYTES);
        int full = CHUNK_BYTES + TAG_BYTES;
        byte[] cur = new byte[full];
        byte[] next = new byte[full];
        int curLen = fill(in, cur);
        if (curLen < TAG_BYTES) throw new IOException("Truncated vault file.");
        long total = 0L;
        int index = 0;
        while (true) {
            int nextLen = (curLen == full) ? fill(in, next) : 0;
            boolean last = nextLen == 0;
            try {
                Cipher cipher = chunkCipher(Cipher.DECRYPT_MODE, prefix, index, last);
                byte[] plain = cipher.doFinal(cur, 0, curLen); // throws unless this chunk's tag verifies
                if (plain.length > 0) {
                    out.write(plain);
                    if (digest != null) digest.update(plain);
                    total += plain.length;
                }
            } catch (AEADBadTagException e) {
                throw new IOException("Vault decryption/authentication failed.", e);
            } catch (GeneralSecurityException e) {
                throw new IOException("Vault decryption/authentication failed.", e);
            }
            if (last) break;
            byte[] swap = cur; cur = next; next = swap;
            curLen = nextLen;
            index++;
            if (curLen < TAG_BYTES) throw new IOException("Truncated vault file.");
        }
        return total;
    }

    private long decryptV1(InputStream in, OutputStream out, MessageDigest digest) throws IOException {
        byte[] nonce = readN(in, NONCE_BYTES);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, nonce));
            cipher.updateAAD(MAGIC_V1);
            byte[] buffer = new byte[8192];
            long total = 0L;
            int count;
            while ((count = in.read(buffer)) != -1) {
                byte[] plain = cipher.update(buffer, 0, count);
                if (plain != null && plain.length > 0) { out.write(plain); if (digest != null) digest.update(plain); total += plain.length; }
            }
            byte[] fin = cipher.doFinal();
            if (fin != null && fin.length > 0) { out.write(fin); if (digest != null) digest.update(fin); total += fin.length; }
            return total;
        } catch (GeneralSecurityException e) {
            throw new IOException("Vault decryption/authentication failed.", e);
        }
    }

    public boolean isEncrypted(File file) throws IOException {
        byte[] magic = header(file);
        if (magic == null) return false;
        if (Arrays.equals(magic, MAGIC_V2)) return file.length() >= MAGIC_V2.length + PREFIX_BYTES + TAG_BYTES;
        if (Arrays.equals(magic, MAGIC_V1)) return file.length() >= MAGIC_V1.length + NONCE_BYTES + TAG_BYTES;
        return false;
    }

    public boolean isLegacyV1(File file) throws IOException {
        byte[] magic = header(file);
        return magic != null && Arrays.equals(magic, MAGIC_V1);
    }

    private static byte[] header(File file) throws IOException {
        if (!file.isFile() || file.length() < 4) return null;
        byte[] header = new byte[4];
        try (InputStream in = new FileInputStream(file)) {
            int offset = 0;
            while (offset < header.length) {
                int n = in.read(header, offset, header.length - offset);
                if (n < 0) return null;
                offset += n;
            }
        }
        return header;
    }

    private Cipher chunkCipher(int mode, byte[] prefix, int index, boolean last) throws GeneralSecurityException {
        byte[] nonce = new byte[NONCE_BYTES];
        System.arraycopy(prefix, 0, nonce, 0, PREFIX_BYTES);
        nonce[8] = (byte) (index >>> 24);
        nonce[9] = (byte) (index >>> 16);
        nonce[10] = (byte) (index >>> 8);
        nonce[11] = (byte) index;
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(mode, key, new GCMParameterSpec(TAG_BITS, nonce));
        cipher.updateAAD(MAGIC_V2);
        cipher.updateAAD(new byte[] { (byte) (last ? 1 : 0) });
        return cipher;
    }

    private static byte[] readN(InputStream in, int n) throws IOException {
        byte[] b = new byte[n];
        int off = 0;
        while (off < n) {
            int r = in.read(b, off, n - off);
            if (r < 0) throw new EOFException();
            off += r;
        }
        return b;
    }

    /** Reads until the buffer is full or EOF; returns bytes read. */
    private static int fill(InputStream in, byte[] buf) throws IOException {
        int off = 0;
        while (off < buf.length) {
            int r = in.read(buf, off, buf.length - off);
            if (r < 0) break;
            off += r;
        }
        return off;
    }

    // --------------------------------------------------------------------- keys

    private static byte[] loadOrCreateKey(File dataDir, File keysDir, char[] passphrase) throws IOException {
        Path path = new File(keysDir, KEY_FILE).toPath();
        boolean separate = !keysDir.getCanonicalFile().equals(dataDir.getCanonicalFile());
        if (!Files.exists(path) && separate) {
            Path legacy = new File(dataDir, KEY_FILE).toPath();
            if (Files.exists(legacy)) {
                Files.move(legacy, path); // migrate v1.0 key out of the data directory
                System.out.println("[LanLink] Moved vault master key out of the data directory -> " + path.toAbsolutePath());
            }
        }
        boolean usePass = passphrase != null && passphrase.length > 0;
        if (Files.exists(path)) {
            byte[] bytes = Files.readAllBytes(path);
            if (bytes.length == KEY_BYTES) {
                if (usePass) {
                    writeKeyFile(path, wrap(bytes, passphrase), true);
                    System.out.println("[LanLink] Vault master key is now protected by your passphrase.");
                }
                restrictPermissions(path);
                return bytes;
            }
            if (bytes.length == WRAPPED_KEY_LENGTH && Arrays.equals(Arrays.copyOf(bytes, 4), MAGIC_KEY)) {
                if (!usePass) {
                    throw new IOException("The vault master key is passphrase-protected. "
                            + "Set the LANLINK_VAULT_PASSPHRASE environment variable and start again.");
                }
                return unwrap(bytes, passphrase);
            }
            throw new IOException("Vault master key file is invalid: " + path.toAbsolutePath());
        }
        byte[] generated = new byte[KEY_BYTES];
        new SecureRandom().nextBytes(generated);
        writeKeyFile(path, usePass ? wrap(generated, passphrase) : generated, false);
        return generated;
    }

    private static void writeKeyFile(Path path, byte[] content, boolean replace) throws IOException {
        Path temporary = Files.createTempFile(path.getParent(), "lanlink-vault-key-", ".tmp");
        try {
            Files.write(temporary, content);
            restrictPermissions(temporary);
            try {
                if (replace) {
                    try {
                        Files.move(temporary, path, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
                    } catch (AtomicMoveNotSupportedException e) {
                        Files.move(temporary, path, StandardCopyOption.REPLACE_EXISTING);
                    }
                } else {
                    Files.move(temporary, path); // never replaces a key another process just created
                }
            } catch (FileAlreadyExistsException e) {
                // lost a creation race; caller re-reads on next start
            }
            restrictPermissions(path);
        } finally {
            Files.deleteIfExists(temporary);
        }
    }

    private static byte[] wrap(byte[] rawKey, char[] passphrase) throws IOException {
        try {
            SecureRandom r = new SecureRandom();
            byte[] salt = new byte[16];
            byte[] nonce = new byte[NONCE_BYTES];
            r.nextBytes(salt);
            r.nextBytes(nonce);
            byte[] kek = SecurityUtil.deriveKey(passphrase, salt, KEK_ITERATIONS);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(kek, "AES"), new GCMParameterSpec(TAG_BITS, nonce));
            c.updateAAD(MAGIC_KEY);
            byte[] ct = c.doFinal(rawKey);
            byte[] out = new byte[WRAPPED_KEY_LENGTH];
            System.arraycopy(MAGIC_KEY, 0, out, 0, 4);
            System.arraycopy(salt, 0, out, 4, 16);
            System.arraycopy(nonce, 0, out, 20, NONCE_BYTES);
            System.arraycopy(ct, 0, out, 32, ct.length);
            return out;
        } catch (GeneralSecurityException e) {
            throw new IOException("Unable to protect vault key with passphrase.", e);
        }
    }

    private static byte[] unwrap(byte[] wrapped, char[] passphrase) throws IOException {
        try {
            byte[] salt = Arrays.copyOfRange(wrapped, 4, 20);
            byte[] nonce = Arrays.copyOfRange(wrapped, 20, 32);
            byte[] ct = Arrays.copyOfRange(wrapped, 32, wrapped.length);
            byte[] kek = SecurityUtil.deriveKey(passphrase, salt, KEK_ITERATIONS);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(kek, "AES"), new GCMParameterSpec(TAG_BITS, nonce));
            c.updateAAD(MAGIC_KEY);
            return c.doFinal(ct);
        } catch (AEADBadTagException e) {
            throw new IOException("Wrong vault passphrase.", e);
        } catch (GeneralSecurityException e) {
            throw new IOException("Unable to unlock vault key.", e);
        }
    }

    private static void restrictPermissions(Path path) {
        try {
            Set<PosixFilePermission> permissions = EnumSet.of(
                    PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE);
            Files.setPosixFilePermissions(path, permissions);
        } catch (Exception ignored) {
            // Windows and non-POSIX filesystems use their native ACL defaults.
        }
    }

    private static MessageDigest sha256() {
        try { return MessageDigest.getInstance("SHA-256"); }
        catch (GeneralSecurityException e) { throw new IllegalStateException("SHA-256 unavailable.", e); }
    }

    private static void deleteQuietly(File file) {
        if (file != null && file.exists()) file.delete();
    }

    /** Test hook: raw key bytes are never exposed; this only reports the key file name. */
    public static String keyFileName() { return KEY_FILE; }

    @SuppressWarnings("unused")
    private static String ascii(byte[] b) { return new String(b, StandardCharsets.US_ASCII); }
}
