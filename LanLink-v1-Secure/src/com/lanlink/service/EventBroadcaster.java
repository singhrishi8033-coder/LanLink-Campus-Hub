package com.lanlink.service;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Real-time change feed.
 *
 * v1.1: long-polling no longer pins a server thread per client. Waiters are parked as callbacks and a single
 * timer thread expires them, so thousands of idle devices cost almost nothing. Each change is tagged with a
 * scope ("messages:general", "notices", "files", "rooms", "polls:general", "all") so clients refresh only
 * what actually changed.
 */
public class EventBroadcaster {
    public interface Listener {
        void onChange(long version, String scopesJson);
    }

    private static final class Waiter {
        final long since;
        final Listener listener;
        final AtomicBoolean done = new AtomicBoolean(false);
        volatile ScheduledFuture<?> timeout;
        Waiter(long since, Listener listener) { this.since = since; this.listener = listener; }
    }

    private static final int MAX_SCOPES = 400;

    private long version = 1L;
    private long minKnownVersion = 0L;
    private final Map<String, Long> scopeVersions = new HashMap<String, Long>();
    private final List<Waiter> waiters = new ArrayList<Waiter>();

    private final ScheduledExecutorService timer = Executors.newSingleThreadScheduledExecutor(daemonFactory("LanLink-Event-Timer"));
    private final ThreadPoolExecutor responder = new ThreadPoolExecutor(2, 8, 30L, TimeUnit.SECONDS,
            new LinkedBlockingQueue<Runnable>(), daemonFactory("LanLink-Event-Responder"));

    private static ThreadFactory daemonFactory(final String name) {
        return new ThreadFactory() {
            private int n = 0;
            @Override
            public Thread newThread(Runnable r) {
                Thread t = new Thread(r, name + "-" + (n++));
                t.setDaemon(true);
                return t;
            }
        };
    }

    public void bump() { bump("all"); }

    public void bump(String scope) {
        List<Waiter> toFire;
        long v;
        synchronized (this) {
            version++;
            scopeVersions.put(scope, version);
            if (scopeVersions.size() > MAX_SCOPES) {
                scopeVersions.clear();
                minKnownVersion = version;
            }
            notifyAll();
            toFire = new ArrayList<Waiter>(waiters);
            waiters.clear();
            v = version;
        }
        for (Waiter w : toFire) fire(w, v);
    }

    public synchronized long getVersion() {
        return version;
    }

    /** JSON array of scopes changed after 'since' ("all" if the client is too stale or from a previous server run). */
    public synchronized String scopesSince(long since) {
        if (since > version || since < minKnownVersion || scopeVersions.containsKey("all") && scopeVersions.get("all") > since) {
            return "[\"all\"]";
        }
        StringBuilder sb = new StringBuilder("[");
        int i = 0;
        for (Map.Entry<String, Long> e : scopeVersions.entrySet()) {
            if (e.getValue() > since) {
                if (i++ > 0) sb.append(",");
                sb.append("\"").append(e.getKey().replace("\\", "").replace("\"", "")).append("\"");
            }
        }
        return sb.append("]").toString();
    }

    /**
     * Calls the listener (on a responder thread) as soon as the version differs from 'since', or after
     * timeoutMs with the unchanged version. Never blocks the caller.
     */
    public void waitAsync(long since, long timeoutMs, Listener listener) {
        final Waiter w = new Waiter(since, listener);
        long v;
        boolean immediate;
        synchronized (this) {
            v = version;
            immediate = (v != since);
            if (!immediate) waiters.add(w);
        }
        if (immediate) {
            fire(w, v);
            return;
        }
        w.timeout = timer.schedule(new Runnable() {
            @Override
            public void run() {
                synchronized (EventBroadcaster.this) { waiters.remove(w); }
                fire(w, getVersion());
            }
        }, timeoutMs, TimeUnit.MILLISECONDS);
    }

    private void fire(final Waiter w, final long v) {
        if (!w.done.compareAndSet(false, true)) return;
        ScheduledFuture<?> t = w.timeout;
        if (t != null) t.cancel(false);
        final String scopes = scopesSince(w.since);
        try {
            responder.execute(new Runnable() {
                @Override
                public void run() { w.listener.onChange(v, scopes); }
            });
        } catch (RuntimeException rejected) {
            // shutting down
        }
    }

    /** Blocking variant kept for tests and simple callers. */
    public synchronized long waitForChange(long since, long timeoutMs) {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (version == since) {
            long rem = deadline - System.currentTimeMillis();
            if (rem <= 0) break;
            try {
                wait(rem);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        return version;
    }

    public synchronized int waitingClients() { return waiters.size(); }

    public void shutdown() {
        timer.shutdownNow();
        responder.shutdownNow();
    }
}
