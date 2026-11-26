package com.lanlink.service;

import com.lanlink.model.SharedFileItem;
import com.lanlink.model.UserAccount;
import com.lanlink.security.AuditService;
import com.lanlink.security.FileCryptoUtil;
import com.lanlink.security.FileSignatureValidator;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.SequenceInputStream;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import static com.lanlink.util.AppConstants.*;

/**
 * Secure file vault (v1.1).
 *
 * - Content-signature screening, canonical-path enforcement, quotas, SHA-256 verification, TTL cleanup
 * - AES-256-GCM chunked encryption at rest (LLV2): downloads are STREAMED and authenticated chunk by chunk,
 *   so no plaintext copy is ever written to disk and big downloads start instantly
 * - No disk or network I/O while holding the service lock: a slow uploader can no longer freeze file listing,
 *   downloads or deletes for everybody else (space and file names are reserved up front instead)
 * - Per-user quota PLUS a hub-wide storage cap, and a per-upload retention choice
 * - v1.0 (LLV1) and plaintext legacy objects are migrated to LLV2 on startup
 */
public class FileService {
    private static final int SIGNATURE_SAMPLE_BYTES = 512;
    private static final String DOWNLOAD_TEMP_PREFIX = "lanlink-download-";
    private static final Set<String> DANGEROUS_EXTENSIONS = new HashSet<String>();
    static {
        Collections.addAll(DANGEROUS_EXTENSIONS, ".exe", ".dll", ".com", ".bat", ".cmd",
                ".scr", ".msi", ".msp", ".ps1", ".psm1", ".vbs", ".vbe", ".jscript",
                ".hta", ".jar", ".class", ".sh", ".bash", ".app", ".deb", ".rpm",
                ".so", ".dylib", ".sys", ".drv", ".lnk", ".reg");
    }

    /** An authorised download: checked under the lock, streamed outside of it. */
    public static final class VerifiedDownload {
        public final SharedFileItem item;
        final File encrypted;
        VerifiedDownload(SharedFileItem item, File encrypted) { this.item = item; this.encrypted = encrypted; }
    }

    private final File dataDir;
    private final File sharedDir;
    private final String sharedDirCanonical;
    /** Always leave this much free on the disk so the OS and the hub itself keep working. */
    private static final long MIN_FREE_DISK_BYTES = 256L * 1024L * 1024L;
    private final long userQuotaBytes;
    private final long hubQuotaBytes;
    private final long fileTtlMs;
    private final AuditService audit;
    private final EventBroadcaster broadcaster;
    private final FileCryptoUtil crypto;
    private final Map<String, SharedFileItem> registry = new HashMap<String, SharedFileItem>();

    // upload reservations (guarded by 'this'): space and names are held while bytes stream in
    private final Map<String, Long> pendingByUser = new HashMap<String, Long>();
    private final Set<String> pendingNames = new HashSet<String>();
    private long pendingTotal = 0L;

    /** Compatibility constructor (key next to data, no hub-wide cap). */
    public FileService(File dataDir, long userQuotaBytes, int ttlHours,
                       AuditService audit, EventBroadcaster broadcaster) {
        this(dataDir, dataDir, null, userQuotaBytes, Long.MAX_VALUE / 4L, ttlHours, audit, broadcaster);
    }

    public FileService(File dataDir, File keysDir, char[] vaultPassphrase, long userQuotaBytes,
                       long hubQuotaBytes, int ttlHours, AuditService audit, EventBroadcaster broadcaster) {
        try {
            if (!dataDir.exists() && !dataDir.mkdirs() && !dataDir.isDirectory()) {
                throw new IOException("Unable to create data directory.");
            }
            this.dataDir = dataDir.getCanonicalFile();
            this.sharedDir = new File(this.dataDir, SHARED_FILES_SUBDIR);
            if (!sharedDir.exists() && !sharedDir.mkdirs() && !sharedDir.isDirectory()) {
                throw new IOException("Unable to create shared file directory.");
            }
            this.sharedDirCanonical = sharedDir.getCanonicalPath();
            String dataBoundary = this.dataDir.getCanonicalPath() + File.separator;
            if (!this.sharedDirCanonical.startsWith(dataBoundary)) {
                throw new IOException("Shared directory must remain inside the configured data directory.");
            }
            this.userQuotaBytes = userQuotaBytes;
            this.hubQuotaBytes = hubQuotaBytes;
            this.fileTtlMs = (long) ttlHours * 3600L * 1000L;
            this.audit = audit;
            this.broadcaster = broadcaster;
            this.crypto = new FileCryptoUtil(this.dataDir, keysDir, vaultPassphrase);
            cleanupStalePrivateTemps();
            indexExistingFiles();
            startExpiryCleanerThread();
        } catch (IOException e) {
            throw new IllegalStateException("Unable to initialize secure file vault: " + e.getMessage(), e);
        }
    }

    public File getSharedDir() { return sharedDir; }
    public long getUserQuotaBytes() { return userQuotaBytes; }

    /**
     * Re-index encrypted vault files after restart. Legacy plaintext (v0) and LLV1 (v1.0) objects are
     * validated and re-encrypted as LLV2 before becoming visible; malformed files are removed.
     */
    private void indexExistingFiles() {
        File[] files = sharedDir.listFiles();
        if (files == null) return;
        for (File file : files) {
            if (!file.isFile()) continue;
            if (file.getName().startsWith(".")) {
                if (file.getName().startsWith(".llupload-") || file.getName().startsWith(".llmeta-")) file.delete();
                continue;
            }
            try {
                if (file.length() > FileCryptoUtil.encryptedLength(MAX_UPLOAD_BYTES) + 32L) {
                    deleteVaultObjectAndMetadata(file.getName());
                    continue;
                }
                String indexedName = sanitizeAndValidateName(file.getName());
                if (!file.getName().equals(indexedName)) {
                    throw new IOException("Unsafe legacy vault filename.");
                }
                if (!isWithinSharedDirectory(file)) {
                    file.delete();
                    continue;
                }

                byte[] hash;
                long plainSize;
                if (crypto.isEncrypted(file)) {
                    boolean legacy = crypto.isLegacyV1(file);
                    MessageDigest md = sha256Digest();
                    if (legacy) {
                        // LLV1 authenticates only at the end: stage privately, then re-encrypt as LLV2.
                        File staged = createPrivateTemp("lanlink-index-", ".tmp");
                        File encryptedTemp = File.createTempFile(".llupload-", ".tmp", sharedDir);
                        try {
                            crypto.decrypt(file, staged);
                            plainSize = staged.length();
                            try (InputStream input = new BufferedInputStream(new FileInputStream(staged));
                                 OutputStream output = new BufferedOutputStream(new FileOutputStream(encryptedTemp))) {
                                crypto.encrypt(input, output, md, plainSize);
                            }
                            hash = md.digest();
                            replaceExistingFile(encryptedTemp, file);
                            audit.log("SYSTEM", "DAEMON", "127.0.0.1", "FILE_VAULT_MIGRATED", file.getName() + " LLV1 -> LLV2");
                        } finally {
                            staged.delete();
                            if (encryptedTemp.exists()) encryptedTemp.delete();
                        }
                    } else {
                        plainSize = crypto.decryptTo(file, OutputStream.nullOutputStream(), md);
                        hash = md.digest();
                    }
                } else {
                    // Migrate legacy plaintext vault objects only after validating their actual signature.
                    if (file.length() <= 0 || file.length() > MAX_UPLOAD_BYTES) {
                        deleteVaultObjectAndMetadata(file.getName());
                        continue;
                    }
                    byte[] signature = readPrefix(file, SIGNATURE_SAMPLE_BYTES);
                    FileSignatureValidator.validate(file.getName(), signature);
                    File encryptedTemp = File.createTempFile(".llupload-", ".tmp", sharedDir);
                    try {
                        MessageDigest md = sha256Digest();
                        try (InputStream input = new BufferedInputStream(new FileInputStream(file));
                             OutputStream output = new BufferedOutputStream(new FileOutputStream(encryptedTemp))) {
                            crypto.encrypt(input, output, md, file.length());
                        }
                        hash = md.digest();
                        plainSize = file.length();
                        replaceExistingFile(encryptedTemp, file);
                    } finally {
                        if (encryptedTemp.exists()) encryptedTemp.delete();
                    }
                }

                SharedFileItem item;
                File metadataFile = metadataFileForSafeName(file.getName());
                if (metadataFile.isFile()) {
                    if (metadataFile.length() > 4096L) throw new IOException("Vault metadata object is oversized.");
                    item = readMetadata(metadataFile);
                    if (!file.getName().equals(item.getFileName()) || item.getSizeBytes() != plainSize ||
                            !MessageDigest.isEqual(fromHex(item.getSha256()), hash)) {
                        throw new IOException("Vault metadata does not match encrypted object.");
                    }
                } else {
                    long modified = file.lastModified();
                    item = new SharedFileItem(file.getName(), plainSize, "SYSTEM", "Host",
                            toHex(hash), modified, modified + fileTtlMs);
                }

                if (System.currentTimeMillis() > item.getExpiresAt()) {
                    deleteVaultObjectAndMetadata(file.getName());
                    continue;
                }
                registry.put(file.getName(), item);
            } catch (Exception e) {
                deleteVaultObjectAndMetadata(file.getName());
                audit.log("SYSTEM", "DAEMON", "127.0.0.1", "FILE_VAULT_REJECTED",
                        file.getName() + " (invalid, unsupported, or unauthentic vault object/metadata)");
            }
        }
        cleanupOrphanMetadata();
    }

    private void startExpiryCleanerThread() {
        Thread cleaner = new Thread(new Runnable() {
            @Override
            public void run() {
                while (true) {
                    try {
                        Thread.sleep(600_000L);
                        purgeExpiredFiles();
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                }
            }
        }, "LanLink-FileExpiry-Cleaner");
        cleaner.setDaemon(true);
        cleaner.start();
    }

    public synchronized void purgeExpiredFiles() {
        long now = System.currentTimeMillis();
        List<String> expired = new ArrayList<String>();
        for (SharedFileItem item : registry.values()) {
            if (now > item.getExpiresAt()) expired.add(item.getFileName());
        }
        for (String name : expired) {
            deleteVaultObjectAndMetadata(name);
            registry.remove(name);
            audit.log("SYSTEM", "DAEMON", "127.0.0.1", "FILE_EXPIRED", name);
        }
        if (!expired.isEmpty()) broadcaster.bump("files");
    }

    public synchronized List<SharedFileItem> listFiles() {
        purgeExpiredFiles();
        List<SharedFileItem> out = new ArrayList<SharedFileItem>(registry.values());
        Collections.sort(out, new Comparator<SharedFileItem>() {
            @Override
            public int compare(SharedFileItem a, SharedFileItem b) {
                return Long.compare(b.getExpiresAt(), a.getExpiresAt());
            }
        });
        return out;
    }

    public synchronized long getUserUsedBytes(String rollNumber) {
        long sum = 0L;
        for (SharedFileItem item : registry.values()) {
            if (rollNumber.equals(item.getUploaderRoll())) sum += item.getSizeBytes();
        }
        return sum;
    }

    public synchronized long getTotalUsedBytes() {
        long sum = 0L;
        for (SharedFileItem item : registry.values()) sum += item.getSizeBytes();
        return sum;
    }

    public SharedFileItem saveUpload(UserAccount actor, String rawName, InputStream in,
                                     long contentLength, String ip) throws IOException {
        return saveUpload(actor, rawName, in, contentLength, ip, 0);
    }

    /**
     * @param ttlHours retention requested by the uploader (0 = hub default). Never longer than the hub default.
     */
    public SharedFileItem saveUpload(UserAccount actor, String rawName, InputStream in,
                                     long contentLength, String ip, int ttlHours) throws IOException {
        if (actor == null) throw new SecurityException("Authentication is required to upload files.");
        if (actor.isMuted()) throw new SecurityException("Muted accounts cannot upload files.");
        if (in == null) throw new IllegalArgumentException("Upload stream is required.");
        String safeName = sanitizeAndValidateName(rawName);
        if (contentLength <= 0) throw new IllegalArgumentException("Empty file upload.");
        if (contentLength > MAX_UPLOAD_BYTES) {
            throw new IllegalArgumentException("File exceeds the 1 GB single-file limit.");
        }
        String roll = actor.getRollNumber();
        File target = fileForSafeName(safeName);

        // 1) reserve space + name under the lock (fast, no I/O besides a purge of expired files)
        synchronized (this) {
            purgeExpiredFiles();
            long used = getUserUsedBytes(roll) + pendingByUser.getOrDefault(roll, 0L);
            if (contentLength > userQuotaBytes || used > userQuotaBytes - contentLength) {
                throw new IllegalArgumentException("Upload exceeds your per-user storage quota.");
            }
            long total = getTotalUsedBytes() + pendingTotal;
            if (total > hubQuotaBytes - contentLength) {
                throw new IllegalArgumentException("The hub's storage is full. Ask the admin to free some space.");
            }
            if (target.exists() || registry.containsKey(safeName) || pendingNames.contains(safeName)) {
                throw new IllegalArgumentException("A file with that name already exists.");
            }
            long free = sharedDir.getUsableSpace();
            if (free > 0L && free - pendingTotal < contentLength + MIN_FREE_DISK_BYTES) {
                throw new IllegalArgumentException("The hub computer is low on disk space. Ask the admin to free some space.");
            }
            pendingNames.add(safeName);
            pendingByUser.put(roll, pendingByUser.getOrDefault(roll, 0L) + contentLength);
            pendingTotal += contentLength;
        }

        File encryptedTemp = null;
        try {
            // 2) stream + encrypt with NO lock held
            int sampleLength = (int) Math.min((long) SIGNATURE_SAMPLE_BYTES, contentLength);
            byte[] signature = readExactly(in, sampleLength);
            FileSignatureValidator.validate(safeName, signature);
            InputStream completeInput = new SequenceInputStream(new ByteArrayInputStream(signature), in);
            encryptedTemp = File.createTempFile(".llupload-", ".tmp", sharedDir);
            MessageDigest digest = sha256Digest();
            try (OutputStream output = new BufferedOutputStream(new FileOutputStream(encryptedTemp))) {
                crypto.encrypt(completeInput, output, digest, contentLength);
            }
            String shaHex = toHex(digest.digest());

            // 3) commit under the lock (rename + tiny metadata write)
            synchronized (this) {
                moveNewFile(encryptedTemp, target);
                long now = System.currentTimeMillis();
                long ttlMs = fileTtlMs;
                if (ttlHours > 0) ttlMs = Math.min(fileTtlMs, (long) ttlHours * 3600L * 1000L);
                SharedFileItem item = new SharedFileItem(safeName, contentLength, roll,
                        actor.getDisplayName(), shaHex, now, now + ttlMs);
                try {
                    persistMetadata(item);
                } catch (IOException metadataFailure) {
                    target.delete();
                    throw metadataFailure;
                }
                registry.put(safeName, item);
                audit.log(roll, actor.getRole(), ip, "FILE_UPLOAD",
                        safeName + " (" + item.getHumanSize() + ", sha256=" + shaHex.substring(0, 12) + ")");
                broadcaster.bump("files");
                return item;
            }
        } finally {
            synchronized (this) {
                pendingNames.remove(safeName);
                long left = pendingByUser.getOrDefault(roll, 0L) - contentLength;
                if (left <= 0L) pendingByUser.remove(roll); else pendingByUser.put(roll, left);
                pendingTotal -= contentLength;
            }
            if (encryptedTemp != null && encryptedTemp.exists()) encryptedTemp.delete();
        }
    }

    /** Returns encrypted storage path. Use openDownload()/prepareDownload() before serving bytes to a client. */
    public synchronized File resolveFile(String rawName) {
        String safeName = sanitizeAndValidateName(rawName);
        purgeExpiredFiles();
        if (!registry.containsKey(safeName)) throw new IllegalArgumentException("File not found.");
        try {
            File file = fileForSafeName(safeName);
            if (!file.exists() || !file.isFile() || !crypto.isEncrypted(file)) {
                throw new IllegalArgumentException("File not found.");
            }
            return file;
        } catch (IOException e) {
            throw new IllegalArgumentException("File path is invalid.", e);
        }
    }

    public synchronized SharedFileItem getFileItem(String rawName) {
        String safeName = sanitizeAndValidateName(rawName);
        purgeExpiredFiles();
        SharedFileItem item = registry.get(safeName);
        if (item == null) throw new IllegalArgumentException("File not found.");
        return item;
    }

    /** Fast checks under the lock; the actual decrypt-and-stream happens in streamDownload() with no lock. */
    public synchronized VerifiedDownload openDownload(String rawName) throws IOException {
        String safeName = sanitizeAndValidateName(rawName);
        purgeExpiredFiles();
        SharedFileItem item = registry.get(safeName);
        if (item == null) throw new IllegalArgumentException("File not found.");
        File encrypted = fileForSafeName(safeName);
        if (!encrypted.isFile() || !crypto.isEncrypted(encrypted) || item.getSizeBytes() > MAX_UPLOAD_BYTES
                || encrypted.length() != FileCryptoUtil.encryptedLength(item.getSizeBytes())) {
            throw new IOException("Vault object is missing, malformed, or is not encrypted.");
        }
        return new VerifiedDownload(item, encrypted);
    }

    /**
     * Streams the plaintext to out. Every 64 KiB chunk is authenticated before release; the whole-file SHA-256
     * is also compared at the end. Throws (and audits) on any integrity failure; callers must then drop the connection.
     */
    public void streamDownload(VerifiedDownload download, OutputStream out) throws IOException {
        MessageDigest md = sha256Digest();
        long written;
        try {
            written = crypto.decryptTo(download.encrypted, out, md);
        } catch (IOException e) {
            audit.log("SYSTEM", "DAEMON", "127.0.0.1", "FILE_INTEGRITY_FAILURE", download.item.getFileName());
            throw e;
        }
        if (written != download.item.getSizeBytes()
                || !MessageDigest.isEqual(fromHex(download.item.getSha256()), md.digest())) {
            audit.log("SYSTEM", "DAEMON", "127.0.0.1", "FILE_INTEGRITY_FAILURE", download.item.getFileName());
            throw new SecurityException("File integrity verification failed.");
        }
        out.flush();
    }

    /**
     * Compatibility helper (tests): decrypts to a private staging file and verifies SHA-256.
     * The HTTP layer streams with openDownload()/streamDownload() instead and never writes plaintext to disk.
     */
    public File prepareDownload(String rawName) throws IOException {
        VerifiedDownload d = openDownload(rawName);
        File plaintext = createPrivateTemp(DOWNLOAD_TEMP_PREFIX, ".tmp");
        try (OutputStream out = new BufferedOutputStream(new FileOutputStream(plaintext))) {
            streamDownload(d, out);
            return plaintext;
        } catch (IOException | RuntimeException e) {
            plaintext.delete();
            throw e;
        }
    }

    public void deletePreparedDownload(File plaintext) {
        if (plaintext == null) return;
        try {
            String path = plaintext.getCanonicalPath();
            String dataPath = dataDir.getCanonicalPath() + File.separator;
            if (path.startsWith(dataPath) && plaintext.getName().startsWith(DOWNLOAD_TEMP_PREFIX)) {
                plaintext.delete();
            }
        } catch (IOException ignored) { }
    }

    public synchronized void deleteFile(UserAccount actor, String rawName, String ip) {
        String safeName = sanitizeAndValidateName(rawName);
        SharedFileItem item = registry.get(safeName);
        if (item == null) throw new IllegalArgumentException("File not found.");
        if (!actor.isModeratorOrAdmin() && !actor.getRollNumber().equals(item.getUploaderRoll())) {
            throw new SecurityException("Only moderators or the uploader can delete this file.");
        }
        deleteVaultObjectAndMetadata(safeName);
        registry.remove(safeName);
        audit.log(actor.getRollNumber(), actor.getRole(), ip, "FILE_DELETE", safeName);
        broadcaster.bump("files");
    }

    private File metadataFileForSafeName(String safeName) throws IOException {
        File metadata = new File(sharedDir, "." + safeName + ".meta");
        String canonical = metadata.getCanonicalPath();
        String boundary = sharedDirCanonical.endsWith(File.separator)
                ? sharedDirCanonical : sharedDirCanonical + File.separator;
        if (!canonical.startsWith(boundary)) {
            throw new IllegalArgumentException("Metadata path outside the shared file directory is blocked.");
        }
        return metadata;
    }

    private void persistMetadata(SharedFileItem item) throws IOException {
        byte[] serialized = serializeMetadata(item);
        File target = metadataFileForSafeName(item.getFileName());
        File temp = File.createTempFile(".llmeta-", ".tmp", sharedDir);
        try {
            try (OutputStream output = new BufferedOutputStream(new FileOutputStream(temp))) {
                crypto.encrypt(new ByteArrayInputStream(serialized), output, null, serialized.length);
            }
            Files.move(temp.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING);
        } finally {
            if (temp.exists()) temp.delete();
        }
    }

    private SharedFileItem readMetadata(File metadataFile) throws IOException {
        ByteArrayOutputStream plain = new ByteArrayOutputStream();
        crypto.decryptTo(metadataFile, plain, null);
        try (DataInputStream input = new DataInputStream(new ByteArrayInputStream(plain.toByteArray()))) {
            int version = input.readInt();
            if (version != 1) throw new IOException("Unsupported vault metadata version.");
            String fileName = input.readUTF();
            long size = input.readLong();
            String uploaderRoll = input.readUTF();
            String uploaderName = input.readUTF();
            String sha256 = input.readUTF();
            long uploadedAt = input.readLong();
            long expiresAt = input.readLong();
            if (input.read() != -1 || size < 0 || sha256.length() != 64) {
                throw new IOException("Malformed vault metadata.");
            }
            return new SharedFileItem(fileName, size, uploaderRoll, uploaderName,
                    sha256, uploadedAt, expiresAt);
        }
    }

    private static byte[] serializeMetadata(SharedFileItem item) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (DataOutputStream output = new DataOutputStream(bytes)) {
            output.writeInt(1);
            output.writeUTF(item.getFileName());
            output.writeLong(item.getSizeBytes());
            output.writeUTF(item.getUploaderRoll());
            output.writeUTF(item.getUploaderName());
            output.writeUTF(item.getSha256());
            output.writeLong(item.getUploadedAt());
            output.writeLong(item.getExpiresAt());
        }
        return bytes.toByteArray();
    }

    private void deleteVaultObjectAndMetadata(String safeName) {
        try {
            File file = fileForSafeName(safeName);
            if (file.exists()) file.delete();
            File metadata = metadataFileForSafeName(safeName);
            if (metadata.exists()) metadata.delete();
        } catch (IOException ignored) { }
    }

    private void cleanupStalePrivateTemps() {
        File[] files = dataDir.listFiles();
        if (files == null) return;
        for (File file : files) {
            String name = file.getName();
            if (file.isFile() && (name.startsWith("lanlink-download-") ||
                    name.startsWith("lanlink-index-") || name.startsWith("lanlink-meta-"))) {
                file.delete();
            }
        }
    }

    private void cleanupOrphanMetadata() {
        File[] files = sharedDir.listFiles();
        if (files == null) return;
        for (File file : files) {
            String name = file.getName();
            if (file.isFile() && name.startsWith(".") && name.endsWith(".meta")) {
                String dataName = name.substring(1, name.length() - ".meta".length());
                if (!new File(sharedDir, dataName).isFile()) file.delete();
            }
        }
    }

    private File fileForSafeName(String safeName) throws IOException {
        File target = new File(sharedDir, safeName);
        String canonical = target.getCanonicalPath();
        String boundary = sharedDirCanonical.endsWith(File.separator)
                ? sharedDirCanonical : sharedDirCanonical + File.separator;
        if (!canonical.startsWith(boundary)) {
            throw new IllegalArgumentException("Path traversal outside the shared file directory is blocked.");
        }
        return target;
    }

    private boolean isWithinSharedDirectory(File file) throws IOException {
        String canonical = file.getCanonicalPath();
        String boundary = sharedDirCanonical.endsWith(File.separator)
                ? sharedDirCanonical : sharedDirCanonical + File.separator;
        return canonical.startsWith(boundary);
    }

    private File createPrivateTemp(String prefix, String suffix) throws IOException {
        File temp = File.createTempFile(prefix, suffix, dataDir);
        try {
            Files.setPosixFilePermissions(temp.toPath(), java.util.EnumSet.of(
                    java.nio.file.attribute.PosixFilePermission.OWNER_READ,
                    java.nio.file.attribute.PosixFilePermission.OWNER_WRITE));
        } catch (Exception ignored) { }
        return temp;
    }

    private static void moveNewFile(File source, File target) throws IOException {
        // Same-directory move exposes only a fully written ciphertext and never replaces an existing name.
        Files.move(source.toPath(), target.toPath());
    }

    private static void replaceExistingFile(File source, File target) throws IOException {
        Files.move(source.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING);
    }

    private static String sanitizeAndValidateName(String raw) {
        if (raw == null || raw.trim().isEmpty()) throw new IllegalArgumentException("Filename is required.");
        String trimmed = raw.trim();
        if (trimmed.indexOf('/') >= 0 || trimmed.indexOf('\\') >= 0 || trimmed.indexOf('\0') >= 0 ||
                trimmed.indexOf(':') >= 0 || trimmed.equals(".") || trimmed.equals("..")) {
            throw new IllegalArgumentException("Path traversal and path-qualified filenames are blocked.");
        }
        String safe = trimmed.replaceAll("[^a-zA-Z0-9._\\- ]", "_");
        if (safe.isEmpty() || safe.startsWith(".")) throw new IllegalArgumentException("Invalid filename.");
        if (safe.length() > 180) throw new IllegalArgumentException("Filename is too long.");

        String lower = safe.toLowerCase(Locale.ROOT);
        String[] parts = lower.split("\\.");
        for (int i = 1; i < parts.length; i++) {
            String extensionPart = "." + parts[i];
            if (DANGEROUS_EXTENSIONS.contains(extensionPart)) {
                throw new IllegalArgumentException("Executable/double-extension filename is blocked.");
            }
            if (i < parts.length - 1 && ALLOWED_EXTENSIONS.contains(extensionPart) &&
                    !(".tar".equals(extensionPart) && ".gz".equals("." + parts[parts.length - 1]))) {
                throw new IllegalArgumentException("Double-extension filename is blocked.");
            }
        }
        int dot = lower.lastIndexOf('.');
        String ext = dot >= 0 ? lower.substring(dot) : "";
        if (!ALLOWED_EXTENSIONS.contains(ext)) {
            throw new IllegalArgumentException("Blocked file type '" + ext + "'. Only supported safe file types are allowed.");
        }
        return safe;
    }

    private static byte[] readExactly(InputStream input, int wanted) throws IOException {
        byte[] bytes = new byte[wanted];
        int offset = 0;
        while (offset < wanted) {
            int count = input.read(bytes, offset, wanted - offset);
            if (count < 0) throw new IOException("Upload ended before its declared Content-Length.");
            if (count == 0) continue;
            offset += count;
        }
        return bytes;
    }

    private static byte[] readPrefix(File file, int max) throws IOException {
        try (InputStream input = new FileInputStream(file)) {
            byte[] bytes = new byte[(int) Math.min(file.length(), (long) max)];
            int offset = 0;
            while (offset < bytes.length) {
                int count = input.read(bytes, offset, bytes.length - offset);
                if (count < 0) break;
                if (count > 0) offset += count;
            }
            if (offset == bytes.length) return bytes;
            byte[] shorter = new byte[offset];
            System.arraycopy(bytes, 0, shorter, 0, offset);
            return shorter;
        }
    }

    private static MessageDigest sha256Digest() {
        try { return MessageDigest.getInstance("SHA-256"); }
        catch (NoSuchAlgorithmException e) { throw new IllegalStateException("SHA-256 is unavailable.", e); }
    }

    private static String toHex(byte[] bytes) {
        StringBuilder result = new StringBuilder(bytes.length * 2);
        for (byte value : bytes) result.append(String.format("%02x", value & 0xFF));
        return result.toString();
    }

    private static byte[] fromHex(String value) {
        if (value == null || value.length() != 64) return new byte[0];
        byte[] bytes = new byte[32];
        try {
            for (int i = 0; i < bytes.length; i++) {
                bytes[i] = (byte) Integer.parseInt(value.substring(i * 2, i * 2 + 2), 16);
            }
            return bytes;
        } catch (RuntimeException e) {
            return new byte[0];
        }
    }
}
