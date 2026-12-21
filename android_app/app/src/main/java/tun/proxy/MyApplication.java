package tun.proxy;

import android.app.Application;
import android.content.SharedPreferences;
import android.util.Log;

import androidx.preference.PreferenceManager;

import java.util.HashSet;
import java.util.Set;

public class MyApplication extends Application {
    private static final String TAG = "MainActivity";

    private final static String PREF_VPN_MODE = "pref_vpn_connection_mode";
    private final static String[] PREF_APP_KEY = {"pref_vpn_disallowed_application", "pref_vpn_allowed_application"};

    private static MyApplication instance;

    public static MyApplication getInstance() {
        return instance;
    }

    @Override
    public void onCreate() {
        super.onCreate();
        instance = this;
    }

    /*
     * Profile setting
     */
    private static final String PREF_PROFILES = "pref_profiles";

    public java.util.List<ProfileItem> loadProfiles() {
        final SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(getApplicationContext());
        String profilesJson = prefs.getString(PREF_PROFILES, "[]");
        java.util.List<ProfileItem> profiles = new java.util.ArrayList<>();
        try {
            org.json.JSONArray array = new org.json.JSONArray(profilesJson);
            for (int i = 0; i < array.length(); i++) {
                profiles.add(ProfileItem.fromJSONObject(array.getJSONObject(i)));
            }
        } catch (org.json.JSONException e) {
            Log.e(TAG, "Error loading profiles", e);
        }
        return profiles;
    }

    public void storeProfiles(java.util.List<ProfileItem> profiles) {
        final SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(getApplicationContext());
        org.json.JSONArray array = new org.json.JSONArray();
        try {
            for (ProfileItem profile : profiles) {
                array.put(profile.toJSONObject());
            }
            prefs.edit().putString(PREF_PROFILES, array.toString()).apply();
        } catch (org.json.JSONException e) {
            Log.e(TAG, "Error storing profiles", e);
        }
    }

    // Position in the profile list of the connection settings in use, 0: no profile ("Manual")
    private static final String PREF_SELECTED_PROFILE = "pref_selected_profile";

    public int loadSelectedProfile() {
        return PreferenceManager.getDefaultSharedPreferences(this).getInt(PREF_SELECTED_PROFILE, 0);
    }

    public void storeSelectedProfile(int position) {
        PreferenceManager.getDefaultSharedPreferences(this).edit().putInt(PREF_SELECTED_PROFILE, position).apply();
    }

    /*
     * VPN connection setting
     */

    public VPNMode loadVPNMode() {
        final SharedPreferences sharedPreferences = PreferenceManager.getDefaultSharedPreferences(getApplicationContext());
        final String vpn_mode = sharedPreferences.getString(PREF_VPN_MODE, MyApplication.VPNMode.DISALLOW.name());
        return VPNMode.valueOf(vpn_mode);
    }

    public void storeVPNMode(VPNMode mode) {
        final SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(getApplicationContext());
        final SharedPreferences.Editor editor = prefs.edit();
        editor.putString(PREF_VPN_MODE, mode.name()).apply();
    }

    public Set<String> loadVPNApplication(VPNMode mode) {
        final SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(getApplicationContext());
        final Set<String> preference = prefs.getStringSet(PREF_APP_KEY[mode.ordinal()], new HashSet<String>());
        return preference;
    }

    public void storeVPNApplication(VPNMode mode, final Set<String> set) {
        final SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(getApplicationContext());
        final SharedPreferences.Editor editor = prefs.edit();
        editor.putStringSet(PREF_APP_KEY[mode.ordinal()], set).apply();
    }

    public enum VPNMode {DISALLOW, ALLOW}

    public enum AppSortBy {APPNAME, PKGNAME}

    public enum AppOrderBy {ASC, DESC}

    public enum ProxyType {
        HTTP, SOCKS5, SOCKS4;

        // SOCKS4 has no username/password authentication
        public boolean isAuthSupported() {
            return this != SOCKS4;
        }
    }

    public enum AuthMethod {NONE, USERNAME_PASSWORD}

    // Same order as the array dns_resolutions
    public enum DnsResolution {
        PROXY,      // the proxy is given host names, no DNS server is used
        CUSTOM_DNS; // the DNS servers of the DNS setting are used

        // Behavior of the versions without this setting
        public static final DnsResolution DEFAULT = CUSTOM_DNS;
    }

    /*
     * Proxy setting
     */
    public static final String PREF_PROXY_CONNECTIVITY_CHECK = "pref_proxy_connectivity_check";

    public boolean loadProxyConnectivityCheck(boolean defValue) {
        final SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(getApplicationContext());
        return prefs.getBoolean(PREF_PROXY_CONNECTIVITY_CHECK, defValue);
    }

    public void storeProxyConnectivityCheck(boolean connectivity) {
        final SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(getApplicationContext());
        final SharedPreferences.Editor editor = prefs.edit();
        editor.putBoolean(PREF_PROXY_CONNECTIVITY_CHECK, connectivity).apply();
    }

    // Not stored in the preferences: the VPN ends with the process, for example when the
    // application is updated, and a stored value would stay true
    private volatile boolean proxyRunning = false;

    public boolean isProxyRunning() {
        return proxyRunning;
    }

    public void setProxyRunning(boolean running) {
        proxyRunning = running;
    }

    /*
     * DNS setting
     */

    private static final String PREF_DNS_USE_CUSTOM = "pref_dns_use_custom";
    public static final String PREF_DNS_PRIMARY = "pref_dns_primary";
    public static final String PREF_DNS_SECONDARY = "pref_dns_secondary";

    public boolean loadUseDnsCustom() {
        final SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(getApplicationContext());
        return prefs.getBoolean(PREF_DNS_USE_CUSTOM, false);
    }

    public void storeUseDnsCustom(boolean isUseDnsCustom) {
        final SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(getApplicationContext());
        final SharedPreferences.Editor editor = prefs.edit();
        editor.putBoolean(PREF_DNS_USE_CUSTOM, isUseDnsCustom).apply();
    }

    public String loadPrimaryDns(String defValue) {
        final SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(getApplicationContext());
        return prefs.getString(PREF_DNS_PRIMARY, defValue);
    }

    public void storePrimaryDns(String primaryDns) {
        final SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(getApplicationContext());
        final SharedPreferences.Editor editor = prefs.edit();
        editor.putString(PREF_DNS_PRIMARY, primaryDns).apply();
    }

    public String loadSecondaryDns(String defValue) {
        final SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(getApplicationContext());
        return prefs.getString(PREF_DNS_SECONDARY, defValue);
    }

    public void storeSecondaryDns(String secondaryDns) {
        final SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(getApplicationContext());
        final SharedPreferences.Editor editor = prefs.edit();
        editor.putString(PREF_DNS_SECONDARY, secondaryDns).apply();
    }
}
