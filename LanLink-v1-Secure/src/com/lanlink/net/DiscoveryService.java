package com.lanlink.net;

import com.lanlink.security.RateLimiter;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.SocketException;
import java.nio.charset.StandardCharsets;

/**
 * LAN auto-discovery. Apps broadcast "LANLINK_DISCOVER?v=1" to UDP port 9091; the hub answers the sender with
 * "LANLINK_HUB|v1|name|scheme|ip|port". No credentials or user data are ever sent, and replies are rate limited.
 */
public class DiscoveryService {
    public static final String REQUEST_PREFIX = "LANLINK_DISCOVER";

    private final int udpPort;
    private final String hubName;
    private final String scheme;
    private final String fallbackIp;
    private final int httpPort;
    private final RateLimiter limiter = new RateLimiter(10, 10_000L);
    private volatile boolean running;
    private DatagramSocket socket;

    public DiscoveryService(int udpPort, String hubName, boolean tls, String fallbackIp, int httpPort) {
        this.udpPort = udpPort;
        this.hubName = hubName == null ? "LanLink" : hubName.replace("|", "/").replace("\n", " ").replace("\r", " ");
        this.scheme = tls ? "https" : "http";
        this.fallbackIp = fallbackIp;
        this.httpPort = httpPort;
    }

    public void start() throws SocketException {
        socket = new DatagramSocket(null);
        socket.setReuseAddress(true);
        socket.bind(new java.net.InetSocketAddress(udpPort));
        socket.setBroadcast(true);
        running = true;
        Thread t = new Thread(new Runnable() {
            @Override
            public void run() { loop(); }
        }, "LanLink-Discovery");
        t.setDaemon(true);
        t.start();
    }

    public int getBoundPort() { return socket == null ? -1 : socket.getLocalPort(); }

    private void loop() {
        byte[] buf = new byte[256];
        while (running) {
            try {
                DatagramPacket p = new DatagramPacket(buf, buf.length);
                socket.receive(p);
                String msg = new String(p.getData(), 0, p.getLength(), StandardCharsets.UTF_8);
                if (!msg.startsWith(REQUEST_PREFIX)) continue;
                String from = p.getAddress().getHostAddress();
                if (!limiter.allow(from)) continue;
                String reply = "LANLINK_HUB|v1|" + hubName + "|" + scheme + "|" + addressFacing(p.getAddress()) + "|" + httpPort;
                byte[] out = reply.getBytes(StandardCharsets.UTF_8);
                socket.send(new DatagramPacket(out, out.length, p.getAddress(), p.getPort()));
            } catch (IOException e) {
                if (running) System.err.println("[LanLink] discovery error: " + e.getMessage());
            }
        }
    }

    /** The local address this machine would use to reach the asking device (right NIC on multi-homed hosts). */
    private String addressFacing(InetAddress peer) {
        try (DatagramSocket probe = new DatagramSocket()) {
            probe.connect(peer, 9);
            InetAddress local = probe.getLocalAddress();
            if (local != null && !local.isAnyLocalAddress()) return local.getHostAddress();
        } catch (IOException ignored) { }
        return fallbackIp;
    }

    public void stop() {
        running = false;
        if (socket != null) socket.close();
    }
}
