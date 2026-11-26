package com.lanlink.service;

import com.lanlink.model.ChatMessage;
import com.lanlink.model.UserAccount;
import com.lanlink.security.AuditService;
import com.lanlink.security.RateLimiter;

import java.io.File;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Automated Concurrency, Disappearing TTL, PIN Lockout & DoS Test Suite.
 */
public class ConcurrencyAndDoSTest {
    public static void main(String[] args) throws Exception {
        File tmpDir = Files.createTempDirectory("lanlink_conc_test").toFile();
        AuditService audit = new AuditService(tmpDir);
        EventBroadcaster broadcaster = new EventBroadcaster();
        AuthService auth = new AuthService(tmpDir, audit, "TestAdmin#2026");
        HubDataService hub = new HubDataService(tmpDir, broadcaster, audit);

        UserAccount u1 = auth.register("2025CSE10", "Aaradhya Test", "Pass12345", "10.0.0.10");
        UserAccount u2 = auth.register("2025CSE11", "Student Two", "Pass12345", "10.0.0.11");

        // Test 1: 50 Concurrent Threads posting simultaneously
        int threads = 50;
        CountDownLatch latch = new CountDownLatch(threads);
        AtomicInteger errors = new AtomicInteger(0);
        List<Thread> workers = new ArrayList<Thread>();
        for (int i = 0; i < threads; i++) {
            final int idx = i;
            Thread t = new Thread(new Runnable() {
                @Override
                public void run() {
                    try {
                        hub.postMessage(u1, "general", "Concurrent msg #" + idx, "", 0L, "10.0.0.10");
                    } catch (Exception e) {
                        errors.incrementAndGet();
                    } finally {
                        latch.countDown();
                    }
                }
            });
            workers.add(t);
            t.start();
        }
        latch.await();
        assertTrue(errors.get() == 0 && hub.getMessages(u1, "general").size() == 50,
                "Test 1: 50 concurrent threads posted cleanly with 0 exceptions");

        // Test 2: Disappearing Message (1-second TTL auto-purge)
        ChatMessage secret = hub.postMessage(u1, "general", "Self-destructing note", "", 1L, "10.0.0.10");
        assertTrue(secret.getExpiresAt() > 0, "Test 2a: Disappearing message created with TTL");
        Thread.sleep(1200L);
        int purged = hub.purgeExpiredMessages();
        assertTrue(purged == 1, "Test 2b: Expired disappearing message purged cleanly after TTL");

        // Test 3: 5-Strike PIN Room Brute-Force Lockout
        hub.createRoom(u1, "secretlab", "Secret Lab", "9876", "10.0.0.10");
        for (int i = 0; i < 5; i++) {
            try { hub.unlockRoom(u2, "secretlab", "000" + i, "10.0.0.11"); } catch (SecurityException ignored) {}
        }
        boolean pinLocked = false;
        try {
            hub.unlockRoom(u2, "secretlab", "9876", "10.0.0.11"); // even correct PIN blocked!
        } catch (SecurityException e) {
            pinLocked = e.getMessage().toLowerCase().contains("locked");
        }
        assertTrue(pinLocked, "Test 3: 5-strike PIN lockout blocks even correct PIN during cooldown");

        // Test 4: Emoji Reactions & Keyword Search
        ChatMessage m = hub.postMessage(u1, "study", "Review Java Socket security", "", 0L, "10.0.0.10");
        hub.reactToMessage(u2, m.getId(), "fire");
        assertTrue(m.toJson().contains("\"fire\":1"), "Test 4a: Emoji reaction recorded");
        hub.reactToMessage(u2, m.getId(), "fire");
        assertTrue(m.toJson().contains("\"fire\":0") || !m.toJson().contains("\"fire\":1"), "Test 4a2: Same user reacting again toggles it off");
        assertTrue(hub.searchMessages(u2, "study", "socket").size() == 1, "Test 4b: Keyword search matched");

        // Test 5: DoS Flood RateLimiter (10 reqs / 60s)
        RateLimiter limiter = new RateLimiter(10, 60_000L);
        int allowed = 0, blocked = 0;
        for (int i = 0; i < 15; i++) {
            if (limiter.allow("flood-ip")) allowed++;
            else blocked++;
        }
        assertTrue(allowed == 10 && blocked == 5, "Test 5: RateLimiter allowed 10 and blocked 5 flood requests");

        System.out.println("\nALL 5 CONCURRENCY, TTL & DOS TESTS PASSED!");
    }

    private static void assertTrue(boolean cond, String label) {
        if (!cond) throw new AssertionError("FAILED: " + label);
        System.out.println("[PASS] " + label);
    }
}
