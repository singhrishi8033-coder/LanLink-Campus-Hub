package com.lanlink.app;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.DownloadManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.net.Uri;
import android.net.DhcpInfo;
import android.net.http.SslCertificate;
import android.net.http.SslError;
import android.net.wifi.WifiManager;
import android.os.Bundle;
import android.os.Environment;
import android.provider.MediaStore;
import android.view.Gravity;
import android.view.View;
import android.webkit.DownloadListener;
import android.webkit.SslErrorHandler;
import android.webkit.URLUtil;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import java.io.ByteArrayInputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * LanLink v1.1 Android WebView wrapper (plain Activity, no AndroidX).
 * - Multi-file upload via FileChooserParams.parseResult
 * - Correct download file names (URLUtil.guessFileName)
 * - Friendly offline screen with Retry / Find hub / Change URL
 * - Same-host navigation lock
 * - Trust-on-first-use certificate pinning for self-signed HTTPS hubs
 * - UDP broadcast hub auto-discovery (server answers on port 9091)
 */
public class MainActivity extends Activity {
    private static final int FILE_CHOOSER_REQ = 101;
    private static final int QR_SCAN_REQ = 102;
    private static final String PREFS = "lanlink_prefs";
    private static final String KEY_URL = "hub_url";
    private static final String PIN_PREFIX = "pin_";
    private static final int DISCOVERY_PORT = 9091;
    private static final String DISCOVERY_REQUEST = "LANLINK_DISCOVER?v=1";
    private static final int DISCOVERY_WINDOW_MS = 2500;

    private WebView webView;
    private View offlineOverlay;
    private TextView offlineText;
    private ValueCallback<Uri[]> fileCallback;
    private AlertDialog sslDialog;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);

        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        bar.addView(makeButton("Scan QR", v -> startQrJoin()), weightParams());
        bar.addView(makeButton("Find hub", v -> discoverHubs()), weightParams());
        bar.addView(makeButton("Hub URL", v -> promptForHubUrl()), weightParams());
        bar.addView(makeButton("Reload", v -> reload()), weightParams());
        root.addView(bar, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));

        FrameLayout content = new FrameLayout(this);
        webView = new WebView(this);
        content.addView(webView, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT));
        offlineOverlay = buildOfflineOverlay();
        offlineOverlay.setVisibility(View.GONE);
        content.addView(offlineOverlay, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT));
        root.addView(content, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f));
        setContentView(root);

        WebSettings settings = webView.getSettings();
        settings.setJavaScriptEnabled(true);   // required by the LanLink PWA; no JS interfaces are exposed
        settings.setDomStorageEnabled(true);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);

        webView.setWebViewClient(new HubWebViewClient());
        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public boolean onShowFileChooser(WebView view, ValueCallback<Uri[]> callback,
                                             FileChooserParams params) {
                if (fileCallback != null) {
                    fileCallback.onReceiveValue(null);
                    fileCallback = null;
                }
                fileCallback = callback;
                try {
                    startActivityForResult(params.createIntent(), FILE_CHOOSER_REQ);
                } catch (Exception e) {
                    fileCallback = null;
                    callback.onReceiveValue(null);
                    return false;
                }
                return true;
            }
        });

        webView.setDownloadListener(new DownloadListener() {
            @Override
            public void onDownloadStart(String url, String userAgent, String contentDisposition,
                                        String mimeType, long contentLength) {
                try {
                    // The web app hands out short-lived, IP-bound download tickets in the URL.
                    String fileName = URLUtil.guessFileName(url, contentDisposition, mimeType);
                    DownloadManager.Request req = new DownloadManager.Request(Uri.parse(url));
                    req.setMimeType(mimeType);
                    req.setTitle(fileName);
                    req.setNotificationVisibility(
                            DownloadManager.Request.VISIBILITY_VISIBLE_NOTIFY_COMPLETED);
                    req.setDestinationInExternalPublicDir(Environment.DIRECTORY_DOWNLOADS, fileName);
                    DownloadManager dm = (DownloadManager) getSystemService(Context.DOWNLOAD_SERVICE);
                    if (dm != null) {
                        dm.enqueue(req);
                        Toast.makeText(MainActivity.this,
                                "Downloading " + fileName + " to Downloads...", Toast.LENGTH_SHORT).show();
                    }
                } catch (Exception e) {
                    Toast.makeText(MainActivity.this,
                            "Download failed: " + e.getMessage(), Toast.LENGTH_LONG).show();
                }
            }
        });

        if (!handleIncomingIntent(getIntent())) {
            String savedUrl = prefs().getString(KEY_URL, "");
            if (savedUrl.isEmpty()) {
                promptForHubUrl();
            } else {
                webView.loadUrl(savedUrl);
            }
        }
    }

    // ---------- UI helpers ----------

    private Button makeButton(String label, View.OnClickListener l) {
        Button b = new Button(this);
        b.setText(label);
        b.setOnClickListener(l);
        return b;
    }

    private LinearLayout.LayoutParams weightParams() {
        return new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
    }

    private View buildOfflineOverlay() {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setGravity(Gravity.CENTER);
        box.setBackgroundColor(Color.parseColor("#0F172A"));
        int pad = (int) (24 * getResources().getDisplayMetrics().density);
        box.setPadding(pad, pad, pad, pad);

        TextView title = new TextView(this);
        title.setText("Can't reach your LanLink hub");
        title.setTextColor(Color.WHITE);
        title.setTextSize(20f);
        title.setGravity(Gravity.CENTER);
        box.addView(title);

        offlineText = new TextView(this);
        offlineText.setTextColor(Color.parseColor("#94A3B8"));
        offlineText.setGravity(Gravity.CENTER);
        offlineText.setPadding(0, pad / 2, 0, pad);
        box.addView(offlineText);

        box.addView(makeButton("Retry", v -> reload()));
        box.addView(makeButton("Scan QR Code", v -> startQrJoin()));
        box.addView(makeButton("Find hub on Wi-Fi", v -> discoverHubs()));
        box.addView(makeButton("Change hub URL", v -> promptForHubUrl()));
        return box;
    }

    private SharedPreferences prefs() {
        return getSharedPreferences(PREFS, MODE_PRIVATE);
    }

    private void reload() {
        offlineOverlay.setVisibility(View.GONE);
        String url = prefs().getString(KEY_URL, "");
        if (url.isEmpty()) {
            promptForHubUrl();
        } else {
            webView.loadUrl(url);
        }
    }

    private void saveAndLoad(String url) {
        prefs().edit().putString(KEY_URL, url).apply();
        offlineOverlay.setVisibility(View.GONE);
        webView.loadUrl(url);
    }

    private void promptForHubUrl() {
        final EditText input = new EditText(this);
        input.setText(prefs().getString(KEY_URL, "http://192.168.43.105:8080"));
        input.setHint("http://192.168.x.x:8080");

        new AlertDialog.Builder(this)
                .setTitle("Connect to LanLink Hub")
                .setMessage("Enter the LAN Share URL printed on the host laptop, or use \"Find hub\":")
                .setView(input)
                .setPositiveButton("Connect", (d, w) -> {
                    String url = input.getText().toString().trim();
                    if (url.isEmpty()) return;
                    if (!url.startsWith("http://") && !url.startsWith("https://")) {
                        url = "http://" + url;
                    }
                    saveAndLoad(url);
                })
                .setNeutralButton("Find hub", (d, w) -> discoverHubs())
                .setNegativeButton("Cancel", null)
                .show();
    }

    // ---------- WebViewClient ----------

    private class HubWebViewClient extends WebViewClient {
        @Override
        public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
            Uri target = request.getUrl();
            Uri hub = Uri.parse(prefs().getString(KEY_URL, ""));
            String hubHost = hub.getHost();
            if (hubHost != null && hubHost.equalsIgnoreCase(target.getHost())) {
                return false; // same host stays inside the app
            }
            try {
                startActivity(new Intent(Intent.ACTION_VIEW, target));
            } catch (Exception ignored) {
                Toast.makeText(MainActivity.this, "No app can open this link", Toast.LENGTH_SHORT).show();
            }
            return true;
        }

        @Override
        public void onPageStarted(WebView view, String url, android.graphics.Bitmap favicon) {
            offlineOverlay.setVisibility(View.GONE);
        }

        @Override
        public void onReceivedError(WebView view, WebResourceRequest request, WebResourceError error) {
            if (request.isForMainFrame()) {
                offlineText.setText("Make sure this phone is on the same Wi-Fi/hotspot as the host laptop "
                        + "and that LanLink is running.\n\n" + prefs().getString(KEY_URL, "")
                        + "\n(" + error.getDescription() + ")");
                offlineOverlay.setVisibility(View.VISIBLE);
            }
        }

        @Override
        public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
            Uri u = Uri.parse(error.getUrl());
            int port = u.getPort() != -1 ? u.getPort() : 443;
            String hostPort = u.getHost() + ":" + port;
            String fingerprint = fingerprintOf(error.getCertificate());
            if (fingerprint == null) {
                handler.cancel();
                return;
            }
            String pinned = prefs().getString(PIN_PREFIX + hostPort, null);
            if (pinned == null) {
                showFirstUseDialog(handler, hostPort, fingerprint);
            } else if (pinned.equals(fingerprint)) {
                handler.proceed();
            } else {
                handler.cancel();
                showCertChangedDialog(hostPort, pinned, fingerprint);
            }
        }
    }

    // ---------- TOFU certificate pinning ----------

    private static String fingerprintOf(SslCertificate cert) {
        try {
            Bundle b = SslCertificate.saveState(cert);
            byte[] der = b.getByteArray("x509-certificate");
            if (der == null) return null;
            X509Certificate x = (X509Certificate) CertificateFactory.getInstance("X.509")
                    .generateCertificate(new ByteArrayInputStream(der));
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(x.getEncoded());
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < digest.length; i++) {
                if (i > 0) sb.append(':');
                sb.append(String.format("%02X", digest[i] & 0xFF));
            }
            return sb.toString();
        } catch (Exception e) {
            return null;
        }
    }

    private void showFirstUseDialog(final SslErrorHandler handler, final String hostPort,
                                    final String fingerprint) {
        if (sslDialog != null && sslDialog.isShowing()) {
            handler.cancel();
            return;
        }
        sslDialog = new AlertDialog.Builder(this)
                .setTitle("Trust this hub's certificate?")
                .setMessage("The hub " + hostPort + " uses a self-signed certificate.\n\n"
                        + "SHA-256 fingerprint:\n" + fingerprint + "\n\n"
                        + "Compare it with the fingerprint shown on the host laptop. "
                        + "Only trust it if they match. Future connections will be pinned to it.")
                .setCancelable(false)
                .setPositiveButton("Trust & pin", (d, w) -> {
                    prefs().edit().putString(PIN_PREFIX + hostPort, fingerprint).apply();
                    handler.proceed();
                })
                .setNegativeButton("Cancel", (d, w) -> handler.cancel())
                .show();
    }

    private void showCertChangedDialog(String hostPort, String pinned, String seen) {
        new AlertDialog.Builder(this)
                .setTitle("WARNING: certificate changed")
                .setMessage("The certificate for " + hostPort + " does NOT match the one you trusted before.\n\n"
                        + "Pinned:\n" + pinned + "\n\nPresented now:\n" + seen + "\n\n"
                        + "This could be a man-in-the-middle attack, or the host regenerated its certificate. "
                        + "The connection was blocked.")
                .setPositiveButton("Keep blocked", null)
                .setNegativeButton("Forget old pin", (d, w) -> {
                    prefs().edit().remove(PIN_PREFIX + hostPort).apply();
                    Toast.makeText(this, "Pin removed. Reload to review the new certificate.",
                            Toast.LENGTH_LONG).show();
                })
                .show();
    }

    // ---------- UDP hub discovery ----------

    private void discoverHubs() {
        Toast.makeText(this, "Searching for LanLink hubs...", Toast.LENGTH_SHORT).show();
        final InetAddress subnetBroadcast = subnetBroadcastAddress();
        new Thread(() -> {
            Map<String, String[]> found = new LinkedHashMap<>(); // ip:port -> {label, url}
            DatagramSocket socket = null;
            try {
                socket = new DatagramSocket();
                socket.setBroadcast(true);
                socket.setSoTimeout(400);
                byte[] req = DISCOVERY_REQUEST.getBytes(StandardCharsets.UTF_8);
                sendQuietly(socket, req, InetAddress.getByName("255.255.255.255"));
                if (subnetBroadcast != null) sendQuietly(socket, req, subnetBroadcast);

                long deadline = System.currentTimeMillis() + DISCOVERY_WINDOW_MS;
                byte[] buf = new byte[512];
                while (System.currentTimeMillis() < deadline) {
                    DatagramPacket p = new DatagramPacket(buf, buf.length);
                    try {
                        socket.receive(p);
                    } catch (SocketTimeoutException e) {
                        continue;
                    }
                    String msg = new String(p.getData(), 0, p.getLength(), StandardCharsets.UTF_8).trim();
                    String[] f = msg.split("\\|");
                    // LANLINK_HUB|v1|<hubName>|<scheme>|<ip>|<port>
                    if (f.length >= 6 && "LANLINK_HUB".equals(f[0]) && "v1".equals(f[1])
                            && ("http".equals(f[3]) || "https".equals(f[3]))) {
                        String key = f[4] + ":" + f[5];
                        if (!found.containsKey(key)) {
                            found.put(key, new String[]{f[2] + "  (" + f[3] + "://" + key + ")",
                                    f[3] + "://" + key});
                        }
                    }
                }
            } catch (Exception ignored) {
                // fall through: show whatever was found
            } finally {
                if (socket != null) socket.close();
            }
            final List<String[]> results = new ArrayList<>(found.values());
            runOnUiThread(() -> showDiscoveryResults(results));
        }, "lanlink-discovery").start();
    }

    private void sendQuietly(DatagramSocket s, byte[] data, InetAddress to) {
        try {
            s.send(new DatagramPacket(data, data.length, to, DISCOVERY_PORT));
        } catch (Exception ignored) {
        }
    }

    private InetAddress subnetBroadcastAddress() {
        try {
            WifiManager wm = (WifiManager) getApplicationContext().getSystemService(Context.WIFI_SERVICE);
            if (wm == null) return null;
            DhcpInfo dhcp = wm.getDhcpInfo();
            if (dhcp == null || dhcp.ipAddress == 0 || dhcp.netmask == 0) return null;
            int broadcast = (dhcp.ipAddress & dhcp.netmask) | ~dhcp.netmask;
            byte[] quads = new byte[4];
            for (int k = 0; k < 4; k++) quads[k] = (byte) ((broadcast >> (k * 8)) & 0xFF); // little-endian
            return InetAddress.getByAddress(quads);
        } catch (Exception e) {
            return null;
        }
    }

    private void showDiscoveryResults(final List<String[]> results) {
        if (isFinishing()) return;
        if (results.isEmpty()) {
            new AlertDialog.Builder(this)
                    .setTitle("No hub found")
                    .setMessage("No LanLink hub answered. Check that you are on the same Wi-Fi/hotspot "
                            + "(some networks block broadcast), or enter the URL manually.")
                    .setPositiveButton("Enter URL", (d, w) -> promptForHubUrl())
                    .setNegativeButton("Close", null)
                    .show();
            return;
        }
        String[] labels = new String[results.size()];
        for (int i = 0; i < labels.length; i++) labels[i] = results.get(i)[0];
        new AlertDialog.Builder(this)
                .setTitle("Select your hub")
                .setItems(labels, (d, which) -> saveAndLoad(results.get(which)[1]))
                .setNegativeButton("Cancel", null)
                .show();
    }


    // ---------- QR Scan & Deep-Link Redirect ----------

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleIncomingIntent(intent);
    }

    private boolean handleIncomingIntent(Intent intent) {
        if (intent == null) return false;
        Uri data = intent.getData();
        if (data == null) return false;
        String target = extractHubUrl(data);
        if (target == null) return false;
        Toast.makeText(this, "Joining LanLink via QR: " + target, Toast.LENGTH_SHORT).show();
        saveAndLoad(target);
        return true;
    }

    private String extractHubUrl(Uri data) {
        if (data == null) return null;
        String scheme = data.getScheme();
        if ("lanlink".equalsIgnoreCase(scheme)) {
            String nested = data.getQueryParameter("url");
            if (nested != null) {
                nested = nested.trim();
                if (nested.startsWith("http://") || nested.startsWith("https://")) {
                    return nested;
                }
            }
            return null;
        }
        if ("http".equalsIgnoreCase(scheme) || "https".equalsIgnoreCase(scheme)) {
            return data.toString();
        }
        return null;
    }

    private void startQrJoin() {
        // 1. Try standard Android QR scanner intent (ZXing / Barcode Scanner / compatible apps)
        Intent zxing = new Intent("com.google.zxing.client.android.SCAN");
        zxing.putExtra("SCAN_MODE", "QR_CODE_MODE");
        try {
            startActivityForResult(zxing, QR_SCAN_REQ);
            return;
        } catch (Exception ignored) {
            // No dedicated ZXing scanner installed; fall back to device Camera/Lens + deep-link redirect
        }
        new AlertDialog.Builder(this)
                .setTitle("Join via QR Code")
                .setMessage("Tap Open Camera and point at the LanLink QR code on the host laptop. "
                        + "When the link pops up, tap it and choose Open with LanLink to join directly inside the app.")
                .setPositiveButton("Open Camera", (d, w) -> {
                    try {
                        startActivity(new Intent(MediaStore.INTENT_ACTION_STILL_IMAGE_CAMERA));
                    } catch (Exception e) {
                        Toast.makeText(this, "Open your camera app and scan the LanLink QR code.", Toast.LENGTH_LONG).show();
                    }
                })
                .setNeutralButton("Paste URL", (d, w) -> promptForHubUrl())
                .setNegativeButton("Cancel", null)
                .show();
    }

    // ---------- Activity plumbing ----------

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        if (requestCode == FILE_CHOOSER_REQ) {
            if (fileCallback != null) {
                // parseResult handles single Uri, ClipData (multi-select) and cancel (returns null)
                fileCallback.onReceiveValue(
                        WebChromeClient.FileChooserParams.parseResult(resultCode, data));
                fileCallback = null;
            }
            return;
        }
        if (requestCode == QR_SCAN_REQ && resultCode == RESULT_OK && data != null) {
            String scanned = data.getStringExtra("SCAN_RESULT");
            if (scanned != null) {
                String target = extractHubUrl(Uri.parse(scanned.trim()));
                if (target != null) {
                    Toast.makeText(this, "Connecting via QR: " + target, Toast.LENGTH_SHORT).show();
                    saveAndLoad(target);
                } else {
                    Toast.makeText(this, "Scanned QR is not a valid LanLink URL", Toast.LENGTH_LONG).show();
                }
            }
            return;
        }
        super.onActivityResult(requestCode, resultCode, data);
    }

    @Override
    protected void onDestroy() {
        if (fileCallback != null) {
            fileCallback.onReceiveValue(null);
            fileCallback = null;
        }
        if (sslDialog != null && sslDialog.isShowing()) sslDialog.dismiss();
        if (webView != null) webView.destroy();
        super.onDestroy();
    }

    @Override
    public void onBackPressed() {
        if (offlineOverlay.getVisibility() == View.VISIBLE) {
            super.onBackPressed();
        } else if (webView != null && webView.canGoBack()) {
            webView.goBack();
        } else {
            super.onBackPressed();
        }
    }
}
