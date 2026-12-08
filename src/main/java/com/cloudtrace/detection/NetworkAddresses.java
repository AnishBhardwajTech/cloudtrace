package com.cloudtrace.detection;

/**
 * Classifies IP address literals as private (RFC 1918, loopback, link-local, IPv6 unique-local)
 * or public. Never does a DNS lookup: anything that is not a plain IPv4 or IPv6 literal is
 * treated as not classifiable and reported as not public.
 */
public final class NetworkAddresses {

    private NetworkAddresses() {
    }

    public static boolean isPublic(String address) {
        if (address == null) {
            return false;
        }
        int[] v4 = parseIpv4(address);
        if (v4 != null) {
            return !isPrivateIpv4(v4);
        }
        if (address.matches("[0-9A-Fa-f:]+") && address.contains(":")) {
            String a = address.toLowerCase();
            boolean nonPublic = a.equals("::1") || a.startsWith("fe8") || a.startsWith("fe9")
                    || a.startsWith("fea") || a.startsWith("feb") || a.startsWith("fc") || a.startsWith("fd");
            return !nonPublic;
        }
        return false;
    }

    public static boolean isPrivate(String address) {
        int[] v4 = parseIpv4(address);
        if (v4 != null) {
            return isPrivateIpv4(v4);
        }
        return address != null && address.contains(":") && !isPublic(address);
    }

    private static boolean isPrivateIpv4(int[] o) {
        return o[0] == 10
                || (o[0] == 172 && o[1] >= 16 && o[1] <= 31)
                || (o[0] == 192 && o[1] == 168)
                || o[0] == 127
                || (o[0] == 169 && o[1] == 254);
    }

    private static int[] parseIpv4(String address) {
        if (address == null || !address.matches("\\d{1,3}(\\.\\d{1,3}){3}")) {
            return null;
        }
        String[] parts = address.split("\\.");
        int[] octets = new int[4];
        for (int i = 0; i < 4; i++) {
            octets[i] = Integer.parseInt(parts[i]);
            if (octets[i] > 255) {
                return null;
            }
        }
        return octets;
    }
}
