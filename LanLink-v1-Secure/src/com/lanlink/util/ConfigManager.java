package com.lanlink.util;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.util.Properties;

import static com.lanlink.util.AppConstants.*;

/**
 * Loads and persists LanLink settings. Missing keys fall back to safe defaults, so a v1.0
 * lanlink.properties keeps working after upgrade.
 */
public class ConfigManager {
    private final Properties props = new Properties();
    private final File configFile;

    public ConfigManager(String path) {
        this.configFile = new File(path);
        props.setProperty("hub.name", "Campus-LAN-Hub");
        props.setProperty("http.port", String.valueOf(DEFAULT_HTTP_PORT));
        props.setProperty("max.threads", String.valueOf(DEFAULT_MAX_THREADS));
        props.setProperty("data.dir", DEFAULT_DATA_DIR);
        props.setProperty("keys.dir", DEFAULT_KEYS_DIR);
        props.setProperty("web.dir", "web");
        props.setProperty("file.ttl.hours", String.valueOf(DEFAULT_FILE_TTL_HOURS));
        props.setProperty("user.quota.mb", "2048");
        props.setProperty("hub.quota.mb", "20480");
        props.setProperty("register.invite.code", "");
        props.setProperty("session.bind.ip", "true");
        props.setProperty("discovery.enabled", "true");
        props.setProperty("discovery.port", String.valueOf(DEFAULT_DISCOVERY_PORT));
        props.setProperty("tls.enabled", "false");
        props.setProperty("tls.keystore", "lanlink.p12");
        props.setProperty("tls.password", "");

        if (configFile.exists()) {
            try (FileInputStream fis = new FileInputStream(configFile)) {
                props.load(fis);
            } catch (IOException e) {
                System.err.println("[LanLink] WARNING: could not read " + path + ": " + e.getMessage());
            }
        } else {
            try (FileOutputStream fos = new FileOutputStream(configFile)) {
                props.store(fos, "LanLink v1.1 Hardened Edition Configuration");
            } catch (IOException ignored) { }
        }
    }

    public String getHubName() { return props.getProperty("hub.name", "Campus-LAN-Hub"); }
    public void setHubName(String v) { props.setProperty("hub.name", v); }
    public int getHttpPort() { return parseInt(props.getProperty("http.port"), DEFAULT_HTTP_PORT); }
    public void setHttpPort(int p) { props.setProperty("http.port", String.valueOf(p)); }
    public int getMaxThreads() { return Math.max(4, parseInt(props.getProperty("max.threads"), DEFAULT_MAX_THREADS)); }
    public String getDataDir() { return props.getProperty("data.dir", DEFAULT_DATA_DIR); }
    public String getKeysDir() { return props.getProperty("keys.dir", DEFAULT_KEYS_DIR); }
    public String getWebDir() { return props.getProperty("web.dir", "web"); }
    public int getFileTtlHours() { return parseInt(props.getProperty("file.ttl.hours"), DEFAULT_FILE_TTL_HOURS); }
    public long getUserQuotaBytes() { return (long) parseInt(props.getProperty("user.quota.mb"), 2048) * 1024L * 1024L; }
    public long getHubQuotaBytes() { return (long) parseInt(props.getProperty("hub.quota.mb"), 20480) * 1024L * 1024L; }
    public String getInviteCode() { return props.getProperty("register.invite.code", "").trim(); }
    public boolean isSessionBindIp() { return Boolean.parseBoolean(props.getProperty("session.bind.ip", "true")); }
    public boolean isDiscoveryEnabled() { return Boolean.parseBoolean(props.getProperty("discovery.enabled", "true")); }
    public int getDiscoveryPort() { return parseInt(props.getProperty("discovery.port"), DEFAULT_DISCOVERY_PORT); }
    public boolean isTlsEnabled() { return Boolean.parseBoolean(props.getProperty("tls.enabled", "false")); }
    public void setTlsEnabled(boolean enabled) { props.setProperty("tls.enabled", String.valueOf(enabled)); }
    public String getTlsKeystore() { return props.getProperty("tls.keystore", "lanlink.p12"); }
    public String getTlsPassword() { return props.getProperty("tls.password", ""); }

    private int parseInt(String s, int fallback) {
        try { return Integer.parseInt(s.trim()); } catch (Exception e) { return fallback; }
    }
}
