package tun.proxy;

import java.util.Locale;

public class HostPortPair {

    private String host = "";
    private int port = -1;

    public HostPortPair() {

    }

    public HostPortPair(String host, int port) {
        this.host = host;
        this.port = port;
    }

    public String getHost() {
        return host;
    }

    public void setHost(String host) {
        this.host = host;
    }

    public int getPort() {
        return port;
    }

    public void setPort(int port) {
        this.port = port;
    }

    /**
     * Parse "host:port" or "[IPv6 address]:port". The brackets are not part of the host.
     */
    public static HostPortPair parse(String hostPort) throws IllegalArgumentException {
        int separator = hostPort.lastIndexOf(':');
        if (separator < 0) {
            throw new IllegalArgumentException("Invalid host:port format:" + hostPort);
        }
        String host = hostPort.substring(0, separator);
        boolean bracketed = host.startsWith("[") && host.endsWith("]");
        if (bracketed) {
            host = host.substring(1, host.length() - 1);
        }
        // Without brackets the port can not be told from the last part of an IPv6 address
        if (bracketed != host.contains(":") || host.contains("[") || host.contains("]")) {
            throw new IllegalArgumentException("Invalid host:port format:" + hostPort);
        }
        return new HostPortPair(host, Integer.parseInt(hostPort.substring(separator + 1)));
    }

    public static String valueOf(String host, int port) {
        return String.format(Locale.ROOT, host.contains(":") ? "[%s]:%d" : "%s:%d", host, port);
    }

    @Override
    public boolean equals(Object obj) {
        HostPortPair other = (HostPortPair) obj;
        if (other == null) {
            return false;
        }
        if (!this.host.equals(other.host)) {
            return false;
        }
        if (this.port != other.port) {
            return false;
        }
        return true;
    }

}
