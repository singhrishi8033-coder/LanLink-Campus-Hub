package com.lanlink.security;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;

/**
 * Sliding-window in-memory rate limiter per IP/user key to block spam and brute-force logins.
 * Idle buckets are evicted so the map cannot grow without bound.
 */
public class RateLimiter {
    private static final int EVICT_THRESHOLD = 2000;

    private final int maxRequests;
    private final long windowMs;
    private final Map<String, Deque<Long>> buckets = new HashMap<String, Deque<Long>>();

    public RateLimiter(int maxRequests, long windowMs) {
        this.maxRequests = maxRequests;
        this.windowMs = windowMs;
    }

    public synchronized boolean allow(String key) {
        long now = System.currentTimeMillis();
        if (buckets.size() > EVICT_THRESHOLD) evict(now);
        Deque<Long> timestamps = buckets.get(key);
        if (timestamps == null) {
            timestamps = new ArrayDeque<Long>();
            buckets.put(key, timestamps);
        }
        while (!timestamps.isEmpty() && (now - timestamps.peekFirst()) > windowMs) {
            timestamps.pollFirst();
        }
        if (timestamps.size() >= maxRequests) {
            return false;
        }
        timestamps.addLast(now);
        return true;
    }

    public synchronized int trackedKeys() {
        return buckets.size();
    }

    private void evict(long now) {
        Iterator<Map.Entry<String, Deque<Long>>> it = buckets.entrySet().iterator();
        while (it.hasNext()) {
            Deque<Long> d = it.next().getValue();
            if (d.isEmpty() || (now - d.peekLast()) > windowMs) it.remove();
        }
    }
}
