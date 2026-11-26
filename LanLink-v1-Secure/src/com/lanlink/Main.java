package com.lanlink;

import com.lanlink.net.DiscoveryService;
import com.lanlink.net.HttpHubServer;
import com.lanlink.net.ServerContext;
import com.lanlink.security.AuditService;
import com.lanlink.service.AuthService;
import com.lanlink.service.EventBroadcaster;
import com.lanlink.service.FileService;
import com.lanlink.service.HubDataService;
import com.lanlink.service.PollService;
import com.lanlink.util.AppConstants;
import com.lanlink.util.ConfigManager;

import java.io.File;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.util.Enumeration;

public class Main {
    public static void main(String[] args) throws Exception {
        ConfigManager cfg = new ConfigManager("lanlink.properties");
        int port = cfg.getHttpPort();
        String name = cfg.getHubName();
        boolean https = cfg.isTlsEnabled();

        for (int i = 0; i < args.length; i++) {
            if ("--port".equals(args[i]) && i + 1 < args.length) port = Integer.parseInt(args[++i]);
            else if ("--name".equals(args[i]) && i + 1 < args.length) name = args[++i];
            else if ("--https".equals(args[i])) https = true;
        }

        File dataDir = new File(cfg.getDataDir());
        File keysDir = new File(cfg.getKeysDir());
        File webDir = new File(cfg.getWebDir());
        if (!dataDir.exists()) dataDir.mkdirs();
        if (!webDir.isDirectory()) {
            System.err.println("[LanLink] Web folder not found: " + webDir.getAbsolutePath());
            System.exit(1);
        }

        String vaultPass = System.getenv("LANLINK_VAULT_PASSPHRASE");
        char[] passphrase = (vaultPass == null || vaultPass.isEmpty()) ? null : vaultPass.toCharArray();

        AuditService audit = new AuditService(dataDir, keysDir);
        EventBroadcaster broadcaster = new EventBroadcaster();
        AuthService auth = new AuthService(dataDir, audit);
        auth.setBindIp(cfg.isSessionBindIp());
        auth.setInviteCode(cfg.getInviteCode());
        HubDataService data = new HubDataService(dataDir, broadcaster, audit);
        PollService polls = new PollService(dataDir, data, broadcaster, audit);
        FileService files = new FileService(dataDir, keysDir, passphrase, cfg.getUserQuotaBytes(),
                cfg.getHubQuotaBytes(), cfg.getFileTtlHours(), audit, broadcaster);

        String ip = detectRealLanIp();
        ServerContext ctx = new ServerContext(name, ip, port, https, webDir, auth, data, polls, files, audit, broadcaster);
        HttpHubServer server = new HttpHubServer(ctx, cfg.getMaxThreads(),
                new File(cfg.getTlsKeystore()), cfg.getTlsPassword());
        server.start();

        DiscoveryService discovery = null;
        if (cfg.isDiscoveryEnabled()) {
            try {
                discovery = new DiscoveryService(cfg.getDiscoveryPort(), name, https, ip, port);
                discovery.start();
            } catch (Exception e) {
                System.err.println("[LanLink] LAN discovery disabled: " + e.getMessage());
                discovery = null;
            }
        }

        final DiscoveryService disc = discovery;
        Thread housekeeping = new Thread(new Runnable() {
            @Override
            public void run() {
                while (true) {
                    try { Thread.sleep(60_000L); } catch (InterruptedException e) { return; }
                    try {
                        auth.purgeExpired();
                        data.purgeExpiredMessages();
                        files.purgeExpiredFiles();
                    } catch (RuntimeException e) {
                        System.err.println("[LanLink] housekeeping: " + e.getMessage());
                    }
                }
            }
        }, "LanLink-Housekeeping");
        housekeeping.setDaemon(true);
        housekeeping.start();

        Runtime.getRuntime().addShutdownHook(new Thread(new Runnable() {
            @Override
            public void run() {
                server.shutdown();
                if (disc != null) disc.stop();
            }
        }));

        String scheme = https ? "https" : "http";
        System.out.println();
        System.out.println("==============================================================");
        System.out.println("  LanLink " + AppConstants.APP_VERSION);
        System.out.println("  Hub name : " + name);
        System.out.println("  Open     : " + scheme + "://" + ip + ":" + port);
        System.out.println("  Local    : " + scheme + "://localhost:" + port);
        System.out.println("  Transport: " + (https ? "HTTPS (TLS 1.2/1.3)" : "plain HTTP (run enable-https for encryption in transit)"));
        System.out.println("  Discovery: " + (disc != null ? "UDP " + cfg.getDiscoveryPort() : "off"));
        System.out.println("  Invite   : " + (auth.isInviteRequired() ? "required to register" : "not required"));
        String boot = auth.getBootstrapAdminPassword();
        if (boot != null) {
            System.out.println("--------------------------------------------------------------");
            System.out.println("  FIRST RUN - admin account created");
            System.out.println("  Roll number : ADMIN01");
            System.out.println("  Password    : " + boot);
            System.out.println("  Shown ONCE. You must change it at first login.");
        }
        System.out.println("==============================================================");
        System.out.println("Press Ctrl+C to stop.");

        Thread.currentThread().join();
    }

    static String detectRealLanIp() {
        String best = null;
        try {
            Enumeration<NetworkInterface> nics = NetworkInterface.getNetworkInterfaces();
            while (nics != null && nics.hasMoreElements()) {
                NetworkInterface nic = nics.nextElement();
                if (!nic.isUp() || nic.isLoopback() || nic.isVirtual()) continue;
                String dn = (nic.getDisplayName() + " " + nic.getName()).toLowerCase();
                if (dn.contains("vmware") || dn.contains("virtualbox") || dn.contains("vbox") || dn.contains("docker")
                        || dn.contains("veth") || dn.contains("hyper-v") || dn.contains("vethernet") || dn.contains("tap")) continue;
                Enumeration<InetAddress> addrs = nic.getInetAddresses();
                while (addrs.hasMoreElements()) {
                    InetAddress a = addrs.nextElement();
                    if (a instanceof Inet4Address && a.isSiteLocalAddress()) {
                        String s = a.getHostAddress();
                        if (s.startsWith("192.168.")) return s;
                        if (best == null) best = s;
                    }
                }
            }
        } catch (Exception ignored) { }
        return best != null ? best : "127.0.0.1";
    }
}
