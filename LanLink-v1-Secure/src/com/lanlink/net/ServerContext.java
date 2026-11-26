package com.lanlink.net;

import com.lanlink.security.AuditService;
import com.lanlink.security.RateLimiter;
import com.lanlink.service.AuthService;
import com.lanlink.service.EventBroadcaster;
import com.lanlink.service.FileService;
import com.lanlink.service.HubDataService;
import com.lanlink.service.PollService;

import java.io.File;

/** Everything a request handler needs, bundled once instead of a 15-argument constructor. */
public final class ServerContext {
    public final String hubName;
    public final String localIp;
    public final int port;
    public final boolean tlsEnabled;
    public final File webDir;
    public final AuthService auth;
    public final HubDataService data;
    public final PollService polls;
    public final FileService files;
    public final AuditService audit;
    public final EventBroadcaster broadcaster;

    /** Login/register attempts per source IP. */
    public final RateLimiter authLimiter = new RateLimiter(15, 60_000L);
    /** Normal reads per signed-in user (events long-poll is exempt). */
    public final RateLimiter readLimiter = new RateLimiter(600, 60_000L);
    /** State-changing requests per signed-in user. */
    public final RateLimiter writeLimiter = new RateLimiter(90, 60_000L);
    /** Downloads per source IP. */
    public final RateLimiter downloadLimiter = new RateLimiter(60, 60_000L);
    /** Caps honeypot audit entries so a scanner cannot flood the log. */
    public final RateLimiter honeypotLimiter = new RateLimiter(5, 60_000L);

    public ServerContext(String hubName, String localIp, int port, boolean tlsEnabled, File webDir,
                         AuthService auth, HubDataService data, PollService polls, FileService files,
                         AuditService audit, EventBroadcaster broadcaster) {
        this.hubName = hubName;
        this.localIp = localIp;
        this.port = port;
        this.tlsEnabled = tlsEnabled;
        this.webDir = webDir;
        this.auth = auth;
        this.data = data;
        this.polls = polls;
        this.files = files;
        this.audit = audit;
        this.broadcaster = broadcaster;
    }
}
