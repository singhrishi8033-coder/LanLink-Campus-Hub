package com.lanlink.service;

import com.lanlink.model.SharedFileItem;
import com.lanlink.model.UserAccount;
import com.lanlink.security.AuditService;
import com.lanlink.util.AppConstants;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.util.Arrays;

/** Standalone security regression suite; run with: java -cp out com.lanlink.service.FileServiceSecurityTest */
public final class FileServiceSecurityTest {
    private static int passed;
    private static int failed;
    private static final byte[] PDF = "%PDF-1.7\nLanLink secure vault test\n".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
    private static final byte[] PNG = new byte[] {
            (byte) 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
            0, 0, 0, 0
    };
    private static final byte[] JPEG = new byte[] { (byte) 0xFF, (byte) 0xD8, (byte) 0xFF, (byte) 0xE0, 0, 1, 2, 3 };
    private static final byte[] ZIP = new byte[] { 'P', 'K', 3, 4, 20, 0, 0, 0, 0, 0, 0, 0 };

    private FileServiceSecurityTest() { }

    public static void main(String[] args) throws Exception {
        run("valid PDF upload encrypts at rest and decrypts byte-for-byte", FileServiceSecurityTest::validPdfRoundTrip);
        run("valid PNG upload decrypts byte-for-byte", FileServiceSecurityTest::validPngRoundTrip);
        run("valid JPEG upload decrypts byte-for-byte", FileServiceSecurityTest::validJpegRoundTrip);
        run("valid ZIP upload decrypts byte-for-byte", FileServiceSecurityTest::validZipRoundTrip);
        run("Windows MZ executable renamed as PDF is rejected", FileServiceSecurityTest::rejectExeAsPdf);
        run("ELF executable disguised as PDF is rejected", FileServiceSecurityTest::rejectElfAsPdf);
        run("PDF extension with PNG content is rejected", FileServiceSecurityTest::rejectMismatchedSignature);
        run("ZIP extension without PK signature is rejected", FileServiceSecurityTest::rejectSpoofedZip);
        run("forward-slash traversal is rejected", FileServiceSecurityTest::rejectForwardTraversal);
        run("backslash traversal is rejected", FileServiceSecurityTest::rejectBackslashTraversal);
        run("double extension notes.pdf.exe is rejected", FileServiceSecurityTest::rejectExecutableDoubleExtension);
        run("double safe extension notes.pdf.txt is rejected", FileServiceSecurityTest::rejectSafeDoubleExtension);
        run("unsupported extension is rejected", FileServiceSecurityTest::rejectUnsupportedExtension);
        run("50 MB single-file cap is enforced before reading the stream", FileServiceSecurityTest::enforceSingleFileCap);
        run("per-user quota overflow is rejected", FileServiceSecurityTest::enforceUserQuota);
        run("empty upload is rejected", FileServiceSecurityTest::rejectEmptyUpload);
        run("short request body is rejected", FileServiceSecurityTest::rejectTruncatedBody);
        run("symlink path escaping the vault boundary is rejected", FileServiceSecurityTest::rejectSymlinkEscape);
        run("AES master key is persisted as a 256-bit key", FileServiceSecurityTest::persistMasterKey);
        run("encrypted file survives service restart and remains decryptable", FileServiceSecurityTest::restartDecryptsExistingFile);
        run("legacy plaintext file is signature-checked and migrated to encryption", FileServiceSecurityTest::migrateLegacyPlaintext);
        run("per-user quota ownership persists across service restart", FileServiceSecurityTest::persistQuotaOwnership);
        run("GCM authentication failure blocks tampered download", FileServiceSecurityTest::rejectTamperedCiphertext);
        run("expired file is removed during startup indexing", FileServiceSecurityTest::deleteExpiredAfterRestart);
        run("uploader can delete own file and registry entry is removed", FileServiceSecurityTest::uploaderCanDelete);

        run("multi-chunk (300 KB) upload round-trips byte-for-byte", FileServiceSecurityTest::multiChunkRoundTrip);
        run("removing the final chunk is detected (truncation)", FileServiceSecurityTest::chunkTruncationDetected);
        run("dropping a middle chunk / reordering is detected", FileServiceSecurityTest::chunkReorderDetected);
        run("hub-wide disk cap is enforced across users", FileServiceSecurityTest::hubCapEnforced);
        run("a stalled upload does not block other file operations", FileServiceSecurityTest::stalledUploadDoesNotBlock);
        run("no plaintext is left on disk after upload or download", FileServiceSecurityTest::noPlaintextOnDisk);

        System.out.println();
        System.out.println("RESULT: " + passed + " passed, " + failed + " failed, " + (passed + failed) + " total");
        if (failed != 0) System.exit(1);
    }

    private static void validPdfRoundTrip() throws Exception {
        Fixture f = new Fixture(100L * 1024L * 1024L, AppConstants.DEFAULT_FILE_TTL_HOURS);
        SharedFileItem item = f.service.saveUpload(f.member, "lecture.pdf", stream(PDF), PDF.length, "127.0.0.1");
        File encrypted = f.service.resolveFile("lecture.pdf");
        byte[] disk = Files.readAllBytes(encrypted.toPath());
        check(disk.length > PDF.length, "encrypted object should include vault header/nonce/tag");
        check(!(new String(disk, java.nio.charset.StandardCharsets.ISO_8859_1).contains("%PDF-1.7")),
                "plaintext PDF header must not be visible at rest");
        File download = f.service.prepareDownload("lecture.pdf");
        try { check(Arrays.equals(PDF, Files.readAllBytes(download.toPath())), "decrypted bytes differ"); }
        finally { f.service.deletePreparedDownload(download); }
        check(item.getSizeBytes() == PDF.length, "metadata should record plaintext size");
    }

    private static void validPngRoundTrip() throws Exception {
        Fixture f = new Fixture(1024 * 1024, AppConstants.DEFAULT_FILE_TTL_HOURS);
        f.service.saveUpload(f.member, "diagram.png", stream(PNG), PNG.length, "127.0.0.1");
        File download = f.service.prepareDownload("diagram.png");
        try { check(Arrays.equals(PNG, Files.readAllBytes(download.toPath())), "decrypted PNG bytes differ"); }
        finally { f.service.deletePreparedDownload(download); }
    }

    private static void validJpegRoundTrip() throws Exception {
        Fixture f = new Fixture(1024 * 1024, 168);
        f.service.saveUpload(f.member, "photo.jpg", stream(JPEG), JPEG.length, "127.0.0.1");
        File download = f.service.prepareDownload("photo.jpg");
        try { check(Arrays.equals(JPEG, Files.readAllBytes(download.toPath())), "decrypted JPEG bytes differ"); }
        finally { f.service.deletePreparedDownload(download); }
    }

    private static void validZipRoundTrip() throws Exception {
        Fixture f = new Fixture(1024 * 1024, 168);
        f.service.saveUpload(f.member, "archive.zip", stream(ZIP), ZIP.length, "127.0.0.1");
        File download = f.service.prepareDownload("archive.zip");
        try { check(Arrays.equals(ZIP, Files.readAllBytes(download.toPath())), "decrypted ZIP bytes differ"); }
        finally { f.service.deletePreparedDownload(download); }
    }

    private static void rejectExeAsPdf() throws Exception {
        Fixture f = new Fixture(1024 * 1024, 168);
        byte[] exe = new byte[] { 'M', 'Z', (byte) 0x90, 0, 3, 0, 0, 0, 4, 0, 0, 0 };
        expect( IOException.class, () -> f.service.saveUpload(f.member, "invoice.pdf", stream(exe), exe.length, "test"));
    }

    private static void rejectElfAsPdf() throws Exception {
        Fixture f = new Fixture(1024 * 1024, 168);
        byte[] elf = new byte[] { 0x7F, 'E', 'L', 'F', 2, 1, 1, 0, 0, 0, 0, 0 };
        expect( IOException.class, () -> f.service.saveUpload(f.member, "report.pdf", stream(elf), elf.length, "test"));
    }

    private static void rejectMismatchedSignature() throws Exception {
        Fixture f = new Fixture(1024 * 1024, 168);
        expect(IOException.class, () -> f.service.saveUpload(f.member, "wrong.pdf", stream(PNG), PNG.length, "test"));
    }

    private static void rejectSpoofedZip() throws Exception {
        Fixture f = new Fixture(1024 * 1024, 168);
        byte[] notZip = "Not a ZIP archive".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        expect(IOException.class, () -> f.service.saveUpload(f.member, "archive.zip", stream(notZip), notZip.length, "test"));
    }

    private static void rejectForwardTraversal() throws Exception {
        Fixture f = new Fixture(1024 * 1024, 168);
        expect(IllegalArgumentException.class, () -> f.service.saveUpload(f.member, "../../evil.txt", stream(PDF), PDF.length, "test"));
    }

    private static void rejectBackslashTraversal() throws Exception {
        Fixture f = new Fixture(1024 * 1024, 168);
        expect(IllegalArgumentException.class, () -> f.service.saveUpload(f.member, "..\\..\\evil.pdf", stream(PDF), PDF.length, "test"));
    }

    private static void rejectExecutableDoubleExtension() throws Exception {
        Fixture f = new Fixture(1024 * 1024, 168);
        expect(IllegalArgumentException.class, () -> f.service.saveUpload(f.member, "notes.pdf.exe", stream(PDF), PDF.length, "test"));
    }

    private static void rejectSafeDoubleExtension() throws Exception {
        Fixture f = new Fixture(1024 * 1024, 168);
        expect(IllegalArgumentException.class, () -> f.service.saveUpload(f.member, "notes.pdf.txt", stream(PDF), PDF.length, "test"));
    }

    private static void rejectUnsupportedExtension() throws Exception {
        Fixture f = new Fixture(1024 * 1024, 168);
        expect(IllegalArgumentException.class, () -> f.service.saveUpload(f.member, "payload.exe", stream(PDF), PDF.length, "test"));
    }

    private static void enforceSingleFileCap() throws Exception {
        Fixture f = new Fixture(100L * 1024L * 1024L, 168);
        expect(IllegalArgumentException.class, () -> f.service.saveUpload(f.member, "huge.pdf",
                new ByteArrayInputStream(new byte[0]), AppConstants.MAX_UPLOAD_BYTES + 1, "test"));
    }

    private static void enforceUserQuota() throws Exception {
        Fixture f = new Fixture(40, 168);
        byte[] first = "%PDF-1.4\n0123456789012345".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        byte[] second = "%PDF-1.4\n0123456789".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        f.service.saveUpload(f.member, "one.pdf", stream(first), first.length, "test");
        expect(IllegalArgumentException.class, () -> f.service.saveUpload(f.member, "two.pdf", stream(second), second.length, "test"));
        check(f.service.getUserUsedBytes(f.member.getRollNumber()) == first.length, "quota accounting should include plaintext bytes");
    }

    private static void rejectEmptyUpload() throws Exception {
        Fixture f = new Fixture(1024 * 1024, 168);
        expect(IllegalArgumentException.class, () -> f.service.saveUpload(f.member, "empty.pdf", stream(new byte[0]), 0, "test"));
    }

    private static void rejectTruncatedBody() throws Exception {
        Fixture f = new Fixture(1024 * 1024, 168);
        expect(IOException.class, () -> f.service.saveUpload(f.member, "truncated.pdf", stream(new byte[] { '%', 'P', 'D' }), 12, "test"));
    }

    private static void rejectSymlinkEscape() throws Exception {
        Fixture f = new Fixture(1024 * 1024, 168);
        Path outside = Files.createTempFile("lanlink-outside-", ".pdf");
        Path link = f.service.getSharedDir().toPath().resolve("escape.pdf");
        try {
            Files.write(outside, PDF);
            Files.createSymbolicLink(link, outside);
            expect(IllegalArgumentException.class, () -> f.service.saveUpload(f.member, "escape.pdf", stream(PDF), PDF.length, "test"));
        } finally {
            Files.deleteIfExists(link);
            Files.deleteIfExists(outside);
        }
    }

    private static void persistMasterKey() throws Exception {
        Fixture f = new Fixture(1024 * 1024, 168);
        File key = new File(f.root, "lanlink.vault.masterkey");
        check(key.isFile() && key.length() == 32, "master key must be exactly 32 bytes");
    }

    private static void restartDecryptsExistingFile() throws Exception {
        Fixture f = new Fixture(1024 * 1024, 168);
        f.service.saveUpload(f.member, "restart.pdf", stream(PDF), PDF.length, "test");
        FileService restarted = new FileService(f.root, 1024 * 1024, 168,
                new AuditService(f.root), new EventBroadcaster());
        check("M3".equals(restarted.getFileItem("restart.pdf").getUploaderRoll()), "uploader metadata should persist across restart");
        File download = restarted.prepareDownload("restart.pdf");
        try { check(Arrays.equals(PDF, Files.readAllBytes(download.toPath())), "restart decrypt mismatch"); }
        finally { restarted.deletePreparedDownload(download); }
    }

    private static void migrateLegacyPlaintext() throws Exception {
        Fixture f = new Fixture(1024 * 1024, 168);
        File legacy = new File(f.service.getSharedDir(), "legacy.pdf");
        Files.write(legacy.toPath(), PDF);
        FileService restarted = new FileService(f.root, 1024 * 1024, 168,
                new AuditService(f.root), new EventBroadcaster());
        byte[] encryptedHeader = new byte[4];
        try (FileInputStream input = new FileInputStream(legacy)) { check(input.read(encryptedHeader) == 4, "encrypted header missing"); }
        check(Arrays.equals(encryptedHeader, new byte[] { 'L', 'L', 'V', '2' }), "legacy file was not migrated to vault format");
        File download = restarted.prepareDownload("legacy.pdf");
        try { check(Arrays.equals(PDF, Files.readAllBytes(download.toPath())), "migrated file does not decrypt"); }
        finally { restarted.deletePreparedDownload(download); }
    }

    private static void persistQuotaOwnership() throws Exception {
        Fixture f = new Fixture(50, 168);
        byte[] first = "%PDF-1.4\n123456789012345678901234567890".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        f.service.saveUpload(f.member, "quota-before-restart.pdf", stream(first), first.length, "test");
        FileService restarted = new FileService(f.root, 50, 168,
                new AuditService(f.root), new EventBroadcaster());
        check(restarted.getUserUsedBytes("M3") == first.length, "per-user usage must be restored from encrypted metadata");
        byte[] second = "%PDF-1.4\nmorebytes".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        expect(IllegalArgumentException.class, () -> restarted.saveUpload(f.member,
                "quota-after-restart.pdf", stream(second), second.length, "test"));
    }

    private static void rejectTamperedCiphertext() throws Exception {
        Fixture f = new Fixture(1024 * 1024, 168);
        f.service.saveUpload(f.member, "tamper.pdf", stream(PDF), PDF.length, "test");
        File encrypted = f.service.resolveFile("tamper.pdf");
        byte[] bytes = Files.readAllBytes(encrypted.toPath());
        bytes[bytes.length - 1] ^= 0x01;
        Files.write(encrypted.toPath(), bytes);
        expect(IOException.class, () -> f.service.prepareDownload("tamper.pdf"));
    }

    private static void deleteExpiredAfterRestart() throws Exception {
        Fixture f = new Fixture(1024 * 1024, 0);
        f.service.saveUpload(f.member, "old.pdf", stream(PDF), PDF.length, "test");
        File encrypted = new File(f.service.getSharedDir(), "old.pdf");
        check(encrypted.exists(), "fixture must exist before restart");
        FileService restarted = new FileService(f.root, 1024 * 1024, 0,
                new AuditService(f.root), new EventBroadcaster());
        check(!encrypted.exists(), "expired encrypted file should be deleted during index");
        check(restarted.listFiles().isEmpty(), "expired file should not be registered");
    }

    private static void uploaderCanDelete() throws Exception {
        Fixture f = new Fixture(1024 * 1024, 168);
        f.service.saveUpload(f.member, "delete.pdf", stream(PDF), PDF.length, "test");
        f.service.deleteFile(f.member, "delete.pdf", "test");
        check(!new File(f.service.getSharedDir(), "delete.pdf").exists(), "encrypted object should be removed");
        check(f.service.listFiles().isEmpty(), "registry should no longer contain deleted object");
    }

    private static byte[] bigPdf(int size) {
        byte[] b = new byte[size];
        new java.util.Random(42).nextBytes(b);
        byte[] head = "%PDF-1.4\n".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        System.arraycopy(head, 0, b, 0, head.length);
        return b;
    }

    private static void multiChunkRoundTrip() throws Exception {
        Fixture f = new Fixture(10L * 1024 * 1024, 168);
        byte[] big = bigPdf(300 * 1024);
        f.service.saveUpload(f.member, "big.pdf", stream(big), big.length, "test");
        File enc = f.service.resolveFile("big.pdf");
        check(enc.length() == com.lanlink.security.FileCryptoUtil.encryptedLength(big.length), "encrypted size must match the LLV2 formula");
        File out = f.service.prepareDownload("big.pdf");
        try { check(Arrays.equals(big, Files.readAllBytes(out.toPath())), "multi-chunk decrypt mismatch"); }
        finally { f.service.deletePreparedDownload(out); }
        java.io.ByteArrayOutputStream sink = new java.io.ByteArrayOutputStream();
        f.service.streamDownload(f.service.openDownload("big.pdf"), sink);
        check(Arrays.equals(big, sink.toByteArray()), "streamed download mismatch");
    }

    private static void chunkTruncationDetected() throws Exception {
        Fixture f = new Fixture(10L * 1024 * 1024, 168);
        byte[] big = bigPdf(200 * 1024);
        f.service.saveUpload(f.member, "trunc.pdf", stream(big), big.length, "test");
        File enc = f.service.resolveFile("trunc.pdf");
        byte[] bytes = Files.readAllBytes(enc.toPath());
        int cut = (200 * 1024) % 65536 + 16;          // size of the final chunk incl. tag
        Files.write(enc.toPath(), Arrays.copyOf(bytes, bytes.length - cut));
        expect(IOException.class, () -> f.service.prepareDownload("trunc.pdf"));
    }

    private static void chunkReorderDetected() throws Exception {
        Fixture f = new Fixture(10L * 1024 * 1024, 168);
        byte[] big = bigPdf(200 * 1024);
        f.service.saveUpload(f.member, "reorder.pdf", stream(big), big.length, "test");
        File enc = f.service.resolveFile("reorder.pdf");
        byte[] bytes = Files.readAllBytes(enc.toPath());
        int chunk = 65536 + 16, base = 12;
        byte[] swapped = bytes.clone();
        System.arraycopy(bytes, base + chunk, swapped, base, chunk);
        System.arraycopy(bytes, base, swapped, base + chunk, chunk);
        Files.write(enc.toPath(), swapped);
        expect(IOException.class, () -> f.service.prepareDownload("reorder.pdf"));
    }

    private static void hubCapEnforced() throws Exception {
        File root = Files.createTempDirectory("lanlink-hubcap-").toFile();
        FileService svc = new FileService(root, root, null, 1024 * 1024, 300, 168, new AuditService(root), new EventBroadcaster());
        UserAccount a = new UserAccount("A1", "User One", "x", "MEMBER", false);
        UserAccount b = new UserAccount("B1", "User Two", "x", "MEMBER", false);
        byte[] blob = bigPdf(200);
        svc.saveUpload(a, "a.pdf", stream(blob), blob.length, "test");
        expect(IllegalArgumentException.class, () -> svc.saveUpload(b, "b.pdf", stream(blob), blob.length, "test"));
    }

    private static void stalledUploadDoesNotBlock() throws Exception {
        Fixture f = new Fixture(10L * 1024 * 1024, 168);
        final java.util.concurrent.CountDownLatch release = new java.util.concurrent.CountDownLatch(1);
        final byte[] data = bigPdf(100 * 1024);
        InputStream slow = new InputStream() {
            int pos = 0;
            @Override public int read() throws IOException {
                byte[] one = new byte[1];
                return read(one, 0, 1) < 0 ? -1 : (one[0] & 0xFF);
            }
            @Override public int read(byte[] b, int off, int len) throws IOException {
                if (pos >= data.length) return -1;
                if (pos >= 1000) {
                    try { release.await(); } catch (InterruptedException e) { throw new IOException(e); }
                }
                int n = Math.min(Math.min(len, 1000), data.length - pos);
                System.arraycopy(data, pos, b, off, n);
                pos += n;
                return n;
            }
        };
        Thread t = new Thread(() -> {
            try { f.service.saveUpload(f.member, "slow.pdf", slow, data.length, "test"); } catch (Exception ignored) { }
        });
        t.start();
        Thread.sleep(300);
        long start = System.nanoTime();
        f.service.listFiles();
        f.service.getUserUsedBytes("M3");
        long ms = (System.nanoTime() - start) / 1_000_000L;
        release.countDown();
        t.join(10_000);
        check(ms < 500, "listFiles blocked for " + ms + " ms behind a stalled upload");
        check(f.service.listFiles().size() == 1, "slow upload should finish once released");
    }

    private static void noPlaintextOnDisk() throws Exception {
        Fixture f = new Fixture(10L * 1024 * 1024, 168);
        byte[] marker = ("%PDF-1.4\nTOPSECRET-MARKER-" + "x".repeat(500)).getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        f.service.saveUpload(f.member, "secret.pdf", stream(marker), marker.length, "test");
        f.service.streamDownload(f.service.openDownload("secret.pdf"), new java.io.ByteArrayOutputStream());
        boolean[] leaked = { false };
        Files.walk(f.root.toPath()).filter(Files::isRegularFile).forEach(pth -> {
            try {
                if (new String(Files.readAllBytes(pth), java.nio.charset.StandardCharsets.ISO_8859_1).contains("TOPSECRET-MARKER")) leaked[0] = true;
            } catch (IOException ignored) { }
        });
        check(!leaked[0], "plaintext marker found on disk");
    }

    private static InputStream stream(byte[] bytes) { return new ByteArrayInputStream(bytes); }

    private static void run(String name, TestCase test) {
        try {
            test.run();
            passed++;
            System.out.println("[PASS] " + name);
        } catch (Throwable t) {
            failed++;
            System.out.println("[FAIL] " + name + " -> " + t.getClass().getSimpleName() + ": " + t.getMessage());
            t.printStackTrace(System.out);
        }
    }

    private static void expect(Class<? extends Throwable> expected, TestCase action) throws Exception {
        try {
            action.run();
        } catch (Throwable actual) {
            if (expected.isInstance(actual)) return;
            throw new AssertionError("Expected " + expected.getSimpleName() + " but caught " + actual, actual);
        }
        throw new AssertionError("Expected " + expected.getSimpleName() + " but no exception was thrown");
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }

    private interface TestCase { void run() throws Exception; }

    private static final class Fixture {
        final File root;
        final UserAccount member = new UserAccount("M3", "Vault Tester", "unused", "MEMBER", false);
        final FileService service;
        Fixture(long quotaBytes, int ttlHours) throws IOException {
            root = Files.createTempDirectory("lanlink-vault-test-").toFile();
            service = new FileService(root, quotaBytes, ttlHours,
                    new AuditService(root), new EventBroadcaster());
        }
    }
}
