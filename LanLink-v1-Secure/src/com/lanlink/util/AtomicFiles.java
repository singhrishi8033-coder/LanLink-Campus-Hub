package com.lanlink.util;

import java.io.BufferedWriter;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.Collections;
import java.util.List;

/**
 * Crash-safe text persistence: write to a temp file in the same directory, then atomically
 * move it over the target. A power cut or crash mid-write can no longer wipe users/chat data.
 */
public final class AtomicFiles {
    private AtomicFiles() {}

    public static void writeLines(File target, Iterable<String> lines) throws IOException {
        File dir = target.getAbsoluteFile().getParentFile();
        if (dir != null && !dir.exists()) dir.mkdirs();
        File tmp = File.createTempFile(".tmp-" + target.getName() + "-", ".part", dir);
        try {
            try (BufferedWriter w = Files.newBufferedWriter(tmp.toPath(), StandardCharsets.UTF_8)) {
                for (String line : lines) {
                    w.write(line);
                    w.newLine();
                }
            }
            try {
                Files.move(tmp.toPath(), target.toPath(),
                        StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(tmp.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            if (tmp.exists()) tmp.delete();
        }
    }

    /** Best-effort variant for callers that must not throw; failures are reported on stderr, never swallowed. */
    public static void writeLinesOrWarn(File target, Iterable<String> lines) {
        try {
            writeLines(target, lines);
        } catch (IOException e) {
            System.err.println("[LanLink] WARNING: could not save " + target.getName() + ": " + e.getMessage());
        }
    }

    public static List<String> readLines(File file) {
        if (!file.isFile()) return Collections.emptyList();
        try {
            return Files.readAllLines(file.toPath(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            System.err.println("[LanLink] WARNING: could not read " + file.getName() + ": " + e.getMessage());
            return Collections.emptyList();
        }
    }
}
