package com.lanlink.security;

import com.lanlink.util.AppConstants;

import java.io.IOException;
import java.util.Locale;

/**
 * Validates an uploaded file's content signature against its declared extension.
 * The check is deliberately fail-closed for formats without a supported signature.
 */
public final class FileSignatureValidator {
    private static final byte[] PNG = new byte[] {
            (byte) 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A
    };
    private static final byte[] OLE = new byte[] {
            (byte) 0xD0, (byte) 0xCF, 0x11, (byte) 0xE0, (byte) 0xA1, (byte) 0xB1, 0x1A, (byte) 0xE1
    };

    private FileSignatureValidator() { }

    public static void validate(String fileName, byte[] prefix) throws IOException {
        if (fileName == null || prefix == null || prefix.length == 0) {
            throw new IOException("Unable to inspect an empty file signature.");
        }
        String lower = fileName.toLowerCase(Locale.ROOT);
        int dot = lower.lastIndexOf('.');
        String ext = dot < 0 ? "" : lower.substring(dot);
        if (!AppConstants.ALLOWED_EXTENSIONS.contains(ext)) {
            throw new IOException("Blocked file extension: " + ext);
        }

        if (isExecutableHeader(prefix)) {
            throw new IOException("Executable or compiled-binary signature detected; upload rejected.");
        }

        boolean valid;
        if (".pdf".equals(ext)) {
            valid = startsWithAscii(prefix, "%PDF-");
        } else if (isZipContainer(ext)) {
            valid = isZip(prefix);
        } else if (".png".equals(ext)) {
            valid = startsWith(prefix, PNG);
        } else if (".jpg".equals(ext) || ".jpeg".equals(ext)) {
            valid = prefix.length >= 3 && u(prefix[0]) == 0xFF && u(prefix[1]) == 0xD8 && u(prefix[2]) == 0xFF;
        } else if (".gif".equals(ext)) {
            valid = startsWithAscii(prefix, "GIF87a") || startsWithAscii(prefix, "GIF89a");
        } else if (".webp".equals(ext)) {
            valid = prefix.length >= 12 && startsWithAscii(prefix, "RIFF") && asciiAt(prefix, 8, "WEBP");
        } else if (".wav".equals(ext)) {
            valid = prefix.length >= 12 && startsWithAscii(prefix, "RIFF") && asciiAt(prefix, 8, "WAVE");
        } else if (".mp4".equals(ext)) {
            valid = prefix.length >= 8 && asciiAt(prefix, 4, "ftyp");
        } else if (".mp3".equals(ext)) {
            valid = startsWithAscii(prefix, "ID3") ||
                    (prefix.length >= 2 && u(prefix[0]) == 0xFF && (u(prefix[1]) & 0xE0) == 0xE0);
        } else if (".gz".equals(ext)) {
            valid = prefix.length >= 2 && u(prefix[0]) == 0x1F && u(prefix[1]) == 0x8B;
        } else if (".tar".equals(ext)) {
            // POSIX ustar magic is at byte offset 257, so inspect enough of the header to reach it.
            valid = prefix.length >= 262 && asciiAt(prefix, 257, "ustar");
        } else if (".doc".equals(ext) || ".ppt".equals(ext) || ".xls".equals(ext)) {
            valid = startsWith(prefix, OLE);
        } else if (isTextExtension(ext)) {
            valid = isPlausibleText(prefix);
        } else {
            valid = false;
        }

        if (!valid) {
            throw new IOException("File content does not match the declared " + ext + " format.");
        }
    }

    private static boolean isZipContainer(String ext) {
        return ".zip".equals(ext) || ".docx".equals(ext) || ".pptx".equals(ext) || ".xlsx".equals(ext);
    }

    private static boolean isZip(byte[] b) {
        return b.length >= 4 && b[0] == 'P' && b[1] == 'K' &&
                ((u(b[2]) == 3 && u(b[3]) == 4) ||
                 (u(b[2]) == 5 && u(b[3]) == 6) ||
                 (u(b[2]) == 7 && u(b[3]) == 8));
    }

    private static boolean isTextExtension(String ext) {
        return ".txt".equals(ext) || ".md".equals(ext) || ".csv".equals(ext) ||
                ".java".equals(ext) || ".py".equals(ext) || ".c".equals(ext) ||
                ".cpp".equals(ext) || ".h".equals(ext) || ".js".equals(ext) ||
                ".html".equals(ext) || ".css".equals(ext) || ".json".equals(ext);
    }

    private static boolean isPlausibleText(byte[] b) {
        if (b.length == 0) return false;
        for (byte value : b) {
            if (value == 0) return false;
        }
        return true;
    }

    /** Reject common executable, object, and bytecode headers before considering file type. */
    private static boolean isExecutableHeader(byte[] b) {
        if (b.length >= 2 && b[0] == 'M' && b[1] == 'Z') return true; // DOS/Windows PE
        if (b.length >= 4 && u(b[0]) == 0x7F && b[1] == 'E' && b[2] == 'L' && b[3] == 'F') return true;
        if (b.length >= 4) {
            int a = u(b[0]), c = u(b[1]), d = u(b[2]), e = u(b[3]);
            boolean machO = (a == 0xFE && c == 0xED && d == 0xFA && (e == 0xCE || e == 0xCF)) ||
                    (a == 0xCE && c == 0xFA && d == 0xED && e == 0xFE) ||
                    (a == 0xCF && c == 0xFA && d == 0xED && e == 0xFE) ||
                    (a == 0xCA && c == 0xFE && d == 0xBA && e == 0xBE); // Mach-O / Java class
            if (machO) return true;
        }
        return false;
    }

    private static boolean startsWithAscii(byte[] b, String s) {
        return asciiAt(b, 0, s);
    }

    private static boolean asciiAt(byte[] b, int offset, String s) {
        if (offset < 0 || b.length < offset + s.length()) return false;
        for (int i = 0; i < s.length(); i++) {
            if ((b[offset + i] & 0xFF) != (s.charAt(i) & 0xFF)) return false;
        }
        return true;
    }

    private static boolean startsWith(byte[] b, byte[] signature) {
        if (b.length < signature.length) return false;
        for (int i = 0; i < signature.length; i++) if (b[i] != signature[i]) return false;
        return true;
    }

    private static int u(byte b) { return b & 0xFF; }
}
