package com.lanlink.net;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLServerSocketFactory;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Hardened zero-dependency HTTP/HTTPS server.
 *
 * - Fixed worker pool with a bounded queue (overflow gets a quick 503, never unbounded memory growth)
 * - Per-IP concurrent-connection cap, so one noisy or malicious device cannot starve everyone else
 * - Idle long-poll clients are parked as callbacks by the EventBroadcaster and hold NO worker thread
 * - TLS 1.2/1.3 only when HTTPS is enabled
 */
public class HttpHubServer {
    public static final int MAX_CONNECTIONS_PER_IP = 64;
    private static final int QUEUE_CAPACITY = 256;

    private final ServerContext ctx;
    private final int maxThreads;
    private final boolean tlsEnabled;
    private final File keystoreFile;
    private final String keystorePassword;

    private final ConcurrentHashMap<String, AtomicInteger> perIp = new ConcurrentHashMap<String, AtomicInteger>();
    private volatile boolean running;
    private ServerSocket serverSocket;
    private ThreadPoolExecutor pool;
    private Thread acceptThread;

    public HttpHubServer(ServerContext ctx, int maxThreads, File keystoreFile, String keystorePassword) {
        this.ctx = ctx;
        this.maxThreads = Math.max(4, maxThreads);
        this.tlsEnabled = ctx.tlsEnabled;
        this.keystoreFile = keystoreFile;
        this.keystorePassword = keystorePassword;
    }

    public void start() {
        try {
            serverSocket = tlsEnabled ? createTlsServerSocket() : new ServerSocket(ctx.port, 128);
            serverSocket.setReuseAddress(true);
        } catch (Exception e) {
            throw new IllegalStateException("Cannot start server on port " + ctx.port + ": " + e.getMessage(), e);
        }
        pool = new ThreadPoolExecutor(maxThreads, maxThreads, 30L, TimeUnit.SECONDS,
                new LinkedBlockingQueue<Runnable>(QUEUE_CAPACITY), new ThreadFactory() {
                    private final AtomicInteger n = new AtomicInteger();
                    @Override
                    public Thread newThread(Runnable r) {
                        Thread t = new Thread(r, "LanLink-Worker-" + n.incrementAndGet());
                        t.setDaemon(true);
                        return t;
                    }
                });
        running = true;
        acceptThread = new Thread(new Runnable() {
            @Override
            public void run() { acceptLoop(); }
        }, "LanLink-Acceptor");
        acceptThread.setDaemon(true);
        acceptThread.start();
    }

    /** Actual bound port (useful when started with port 0 in tests). */
    public int getBoundPort() { return serverSocket == null ? -1 : serverSocket.getLocalPort(); }

    private void acceptLoop() {
        while (running) {
            Socket client;
            try {
                client = serverSocket.accept();
            } catch (IOException e) {
                if (running) System.err.println("[LanLink] accept failed: " + e.getMessage());
                continue;
            }
            final String ip = client.getInetAddress().getHostAddress();
            AtomicInteger counter = perIp.computeIfAbsent(ip, k -> new AtomicInteger());
            if (counter.incrementAndGet() > MAX_CONNECTIONS_PER_IP) {
                counter.decrementAndGet();
                reject(client, "429 Too Many Requests", "Too many open connections from your device.");
                continue;
            }
            final Runnable onClose = new Runnable() {
                @Override
                public void run() {
                    AtomicInteger c = perIp.get(ip);
                    if (c != null && c.decrementAndGet() <= 0) perIp.remove(ip, c);
                }
            };
            try {
                client.setTcpNoDelay(true);
                client.setSoTimeout(HttpClientHandler.HEADER_READ_TIMEOUT_MS);
                pool.execute(new HttpClientHandler(client, ctx, onClose));
            } catch (RejectedExecutionException busy) {
                onClose.run();
                reject(client, "503 Service Unavailable", "The hub is busy. Please retry in a moment.");
            } catch (IOException e) {
                onClose.run();
                try { client.close(); } catch (IOException ignored) { }
            }
        }
    }

    private void reject(Socket client, String status, String message) {
        try {
            client.setSoTimeout(2000);
            String body = "{\"error\":\"" + message + "\"}";
            String resp = "HTTP/1.1 " + status + "\r\nContent-Type: application/json; charset=UTF-8\r\n"
                    + "Retry-After: 3\r\nConnection: close\r\nContent-Length: "
                    + body.getBytes(StandardCharsets.UTF_8).length + "\r\n\r\n" + body;
            OutputStream out = client.getOutputStream();
            out.write(resp.getBytes(StandardCharsets.UTF_8));
            out.flush();
        } catch (IOException ignored) {
        } finally {
            try { client.close(); } catch (IOException ignored) { }
        }
    }

    private ServerSocket createTlsServerSocket() throws Exception {
        if (keystoreFile == null || !keystoreFile.isFile()) {
            throw new IOException("TLS keystore not found: " + keystoreFile + ". Run enable-https first.");
        }
        if (keystorePassword == null || keystorePassword.isEmpty()) {
            throw new IOException("tls.password is empty in lanlink.properties. Run enable-https to generate one.");
        }
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (FileInputStream in = new FileInputStream(keystoreFile)) {
            ks.load(in, keystorePassword.toCharArray());
        }
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, keystorePassword.toCharArray());
        SSLContext sslContext = SSLContext.getInstance("TLS");
        sslContext.init(kmf.getKeyManagers(), null, null);
        SSLServerSocketFactory factory = sslContext.getServerSocketFactory();
        SSLServerSocket ssl = (SSLServerSocket) factory.createServerSocket(ctx.port, 128, (InetAddress) null);
        try {
            ssl.setEnabledProtocols(new String[] { "TLSv1.3", "TLSv1.2" });
        } catch (IllegalArgumentException e) {
            ssl.setEnabledProtocols(new String[] { "TLSv1.2" });
        }
        return ssl;
    }

    public void shutdown() {
        running = false;
        try { if (serverSocket != null) serverSocket.close(); } catch (IOException ignored) { }
        if (pool != null) pool.shutdownNow();
        ctx.broadcaster.shutdown();
    }
}
