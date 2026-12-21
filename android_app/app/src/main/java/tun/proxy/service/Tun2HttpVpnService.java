package tun.proxy.service;

import android.annotation.SuppressLint;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.net.VpnService;
import android.os.Binder;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.text.TextUtils;
import android.util.Log;
import android.widget.Toast;

import androidx.core.app.ServiceCompat;
import androidx.preference.PreferenceManager;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import tun.proxy.MyApplication;
import tun.proxy.R;
import tun.utils.NetUtil;

@SuppressLint("VpnServicePolicy")
public class Tun2HttpVpnService extends VpnService {
    private static final String TAG = "TunProxy.Service";

    public static final String PREF_PROXY_HOST = "pref_proxy_host";
    public static final String PREF_PROXY_PORT = "pref_proxy_port";
    public static final String PREF_PROXY_TYPE = "pref_proxy_type";
    public static final String PREF_PROXY_AUTH_METHOD = "pref_proxy_auth_method";
    public static final String PREF_PROXY_USERNAME = "pref_proxy_username";
    public static final String PREF_PROXY_PASSWORD = "pref_proxy_password";
    public static final String PREF_PROXY_DNS_RESOLUTION = "pref_proxy_dns_resolution";
    // Not a real server, the engine answers all queries. Reserved by fake_dns.c
    private static final String PROXY_DNS_SERVER = "198.18.0.1";
    private static final int AUTH_PROBE_TIMEOUT = 5000; // milliseconds

    private static final String ACTION_CONNECT = "tun.proxy.action.CONNECT";
    private static final String ACTION_DISCONNECT = "tun.proxy.action.DISCONNECT";

    static {
        System.loadLibrary("tun2http");
    }

    private final Handler mainHandler = new Handler(Looper.getMainLooper());

    // The established VPN interface, null when disconnected. Written on the main thread only,
    // and while holding the monitor of this object.
    private volatile ParcelFileDescriptor tunnel;

    // Resolves the proxy host before the VPN is established, null otherwise. Main thread only.
    private Thread resolver;

    private static native int nativeMtu();

    private native boolean nativeStart(int tun, String proxyIp, int proxyPort, int proxyType,
                                       String proxyUser, String proxyPass, String authChallenge,
                                       String[] dhcpDns, boolean proxyDns);

    private static native void nativeStop();

    public static void start(Context context) {
        send(context, ACTION_CONNECT);
    }

    public static void stop(Context context) {
        send(context, ACTION_DISCONNECT);
    }

    private static void send(Context context, String action) {
        context.startService(new Intent(action, null, context, Tun2HttpVpnService.class));
    }

    /*
     * Service life cycle
     */

    /**
     * Binder for the activities of this application.
     */
    public class LocalBinder extends Binder {
        public boolean isConnected() {
            return tunnel != null || resolver != null;
        }
    }

    @Override
    public IBinder onBind(Intent intent) {
        // The system binds with SERVICE_INTERFACE and needs the binder of VpnService
        IBinder systemBinder = super.onBind(intent);
        return systemBinder != null ? systemBinder : new LocalBinder();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent != null ? intent.getAction() : null;
        Log.i(TAG, "onStartCommand " + action);
        if (ACTION_CONNECT.equals(action)) {
            connect();
        } else if (ACTION_DISCONNECT.equals(action)) {
            disconnect();
        }
        return START_STICKY;
    }

    @Override
    public void onRevoke() {
        Log.i(TAG, "VPN permission revoked");
        disconnect();
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        disconnect();
        super.onDestroy();
    }

    /*
     * Connection
     */

    private void connect() {
        if (tunnel != null || resolver != null) {
            return;
        }
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(this);
        final String host = prefs.getString(PREF_PROXY_HOST, "");
        final int port = prefs.getInt(PREF_PROXY_PORT, -1);
        if (!NetUtil.isValidHost(host) || !NetUtil.isValiPort(port)) {
            return;
        }
        // Must be done before the VPN is established: this application can be routed into the VPN,
        // where no DNS query is answered until the engine runs, and the engine needs this address.
        resolver = new Thread(() -> {
            String ip = null;
            try {
                ip = InetAddress.getByName(host).getHostAddress();
            } catch (UnknownHostException e) {
                Log.e(TAG, "DNS resolution failed for " + host + ": " + e.getMessage());
            }
            final Thread current = Thread.currentThread();
            final String proxyIp = ip;
            mainHandler.post(() -> {
                if (resolver != current) {
                    return; // disconnected in the meantime
                }
                resolver = null;
                if (proxyIp != null) {
                    establish(proxyIp, port);
                }
            });
        });
        resolver.start();
    }

    private void establish(String proxyIp, int proxyPort) {
        boolean proxyDns = isProxyDns();
        List<String> dnsServers = proxyDns ? Collections.singletonList(PROXY_DNS_SERVER) : selectDnsServers();
        ParcelFileDescriptor established = configure(dnsServers).establish();
        if (established == null) {
            throw new IllegalStateException(getString(R.string.msg_start_failed));
        }
        tunnel = established;
        startProxy(established, proxyIp, proxyPort, getDhcpDns(dnsServers), proxyDns);
    }

    private void disconnect() {
        resolver = null;
        synchronized (this) {
            if (tunnel != null) {
                nativeStop();
                try {
                    tunnel.close();
                } catch (IOException e) {
                    Log.w(TAG, "Closing the VPN interface failed", e);
                }
                tunnel = null;
                MyApplication.getInstance().setProxyRunning(false);
            }
        }
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE);
    }

    private boolean isProxyDns() {
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(this);
        return MyApplication.DnsResolution.valueOf(prefs.getString(PREF_PROXY_DNS_RESOLUTION,
                MyApplication.DnsResolution.DEFAULT.name())) == MyApplication.DnsResolution.PROXY;
    }

    private List<String> selectDnsServers() {
        MyApplication app = MyApplication.getInstance();
        if (!app.loadUseDnsCustom()) {
            return NetUtil.getDefaultDNS(app);
        }
        List<String> servers = new ArrayList<>();
        for (String dns : new String[]{
                app.loadPrimaryDns(getString(R.string.dns_google_primary)),
                app.loadSecondaryDns(getString(R.string.dns_google_secondary))}) {
            if (!TextUtils.isEmpty(dns)) {
                servers.add(dns);
            }
        }
        return servers;
    }

    private Builder configure(List<String> dnsServers) {
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(this);
        Builder vpn = new Builder()
                .setSession(getString(R.string.app_name))
                .setMtu(nativeMtu())
                .addAddress(prefs.getString("vpn4", "10.1.10.1"), 32)
                .addAddress(prefs.getString("vpn6", "fd00:1:fd00:1:fd00:1:fd00:1"), 128)
                .addRoute(getString(R.string.all_ip_ipv4), 0)
                .addRoute(getString(R.string.all_ip_ipv6), 0);

        Log.i(TAG, "DNS servers " + dnsServers);
        for (String dns : dnsServers) {
            vpn.addDnsServer(dns);
        }
        if (dnsServers.isEmpty()) {
            Toast.makeText(this, "DNS settings not found", Toast.LENGTH_SHORT).show();
        }
        selectApplications(vpn);
        return vpn;
    }

    /**
     * Apply the allowed or disallowed applications, and forget those that were uninstalled.
     */
    private void selectApplications(Builder vpn) {
        MyApplication app = MyApplication.getInstance();
        MyApplication.VPNMode mode = app.loadVPNMode();
        Set<String> installed = new HashSet<>();
        for (String packageName : app.loadVPNApplication(mode)) {
            try {
                if (mode == MyApplication.VPNMode.DISALLOW) {
                    vpn.addDisallowedApplication(packageName);
                } else {
                    vpn.addAllowedApplication(packageName);
                }
                installed.add(packageName);
            } catch (PackageManager.NameNotFoundException e) {
                Log.i(TAG, packageName + " is not installed any more");
            }
        }
        Log.d(TAG, mode + " " + installed);
        app.storeVPNApplication(mode, installed);
    }

    /**
     * DNS servers to announce by DHCP. DHCPv4 can only carry IPv4 addresses.
     */
    private String[] getDhcpDns(List<String> dnsServers) {
        List<String> dnsList = new ArrayList<>();
        for (String dns : dnsServers) {
            if (NetUtil.isValidIPv4Address(dns)) {
                dnsList.add(dns);
            }
        }
        if (dnsList.isEmpty()) {
            dnsList.add(getString(R.string.dns_google_primary));
        }
        return dnsList.toArray(new String[0]);
    }

    private void startProxy(ParcelFileDescriptor tun, String ip, int port, String[] dhcpDns, boolean proxyDns) {
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(this);
        final MyApplication.ProxyType type = MyApplication.ProxyType.valueOf(
                prefs.getString(PREF_PROXY_TYPE, MyApplication.ProxyType.HTTP.name()));
        final MyApplication.AuthMethod authMethod = MyApplication.AuthMethod.valueOf(
                prefs.getString(PREF_PROXY_AUTH_METHOD, MyApplication.AuthMethod.NONE.name()));
        final boolean useAuth = type.isAuthSupported() && authMethod == MyApplication.AuthMethod.USERNAME_PASSWORD;
        final String user = useAuth ? prefs.getString(PREF_PROXY_USERNAME, "") : "";
        final String password = useAuth ? prefs.getString(PREF_PROXY_PASSWORD, "") : "";

        new Thread(() -> {
            // HTTP proxy: learn whether Basic or Digest is required before the first request
            String challenge = "";
            if (type == MyApplication.ProxyType.HTTP && !TextUtils.isEmpty(user)) {
                challenge = probeProxyAuthChallenge(ip, port);
            }
            synchronized (this) {
                if (tunnel != tun) {
                    return; // disconnected in the meantime
                }
                if (nativeStart(tun.getFd(), ip, port, type.ordinal(), user, password, challenge, dhcpDns, proxyDns)) {
                    MyApplication.getInstance().setProxyRunning(true);
                    return;
                }
            }
            Log.e(TAG, "The proxy engine could not be started");
            disconnectLater(tun);
        }).start();
    }

    private void disconnectLater(ParcelFileDescriptor tun) {
        mainHandler.post(() -> {
            if (tunnel == tun) {
                disconnect();
            }
        });
    }

    /**
     * Send a CONNECT request without credentials to the HTTP proxy
     * and return the response header when authentication is required.
     */
    private String probeProxyAuthChallenge(String proxyIp, int proxyPort) {
        try (Socket socket = new Socket()) {
            // bind creates the file descriptor, so that it can be excluded from the VPN
            socket.bind(null);
            if (!protect(socket)) {
                Log.w(TAG, "Proxy authentication probe: protect failed");
                return "";
            }
            socket.connect(new InetSocketAddress(proxyIp, proxyPort), AUTH_PROBE_TIMEOUT);
            socket.setSoTimeout(AUTH_PROBE_TIMEOUT);
            String target = (proxyIp.contains(":") ? "[" + proxyIp + "]" : proxyIp) + ":" + proxyPort;
            String request = "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n";
            OutputStream out = socket.getOutputStream();
            out.write(request.getBytes(StandardCharsets.ISO_8859_1));
            out.flush();

            InputStream in = socket.getInputStream();
            ByteArrayOutputStream header = new ByteArrayOutputStream();
            byte[] buffer = new byte[4096];
            int len;
            while (header.size() < 16 * 1024 && (len = in.read(buffer)) > 0) {
                header.write(buffer, 0, len);
                String response = header.toString(StandardCharsets.ISO_8859_1.name());
                int end = response.indexOf("\r\n\r\n");
                if (end >= 0) {
                    response = response.substring(0, end + 4);
                    if (response.matches("(?s)HTTP/1\\.\\d 407.*")) {
                        return response;
                    }
                    break;
                }
            }
        } catch (IOException e) {
            Log.w(TAG, "Proxy authentication probe failed: " + e.getMessage());
        }
        return "";
    }
}
