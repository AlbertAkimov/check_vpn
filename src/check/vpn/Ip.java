package check.vpn;

final class Ip {
    private Ip() {
    }

    static boolean isIpv4(String ip) {
        if (ip == null) {
            return false;
        }
        String[] parts = ip.split("\\.");
        if (parts.length != 4) {
            return false;
        }
        for (String part : parts) {
            if (part.isEmpty() || part.length() > 3) {
                return false;
            }
            for (int i = 0; i < part.length(); i++) {
                if (!Character.isDigit(part.charAt(i))) {
                    return false;
                }
            }
            int n = Integer.parseInt(part);
            if (n > 255) {
                return false;
            }
        }
        return true;
    }

    static int toInt(String ip) {
        if (!isIpv4(ip)) {
            throw new IllegalArgumentException(ip);
        }
        String[] parts = ip.split("\\.");
        int value = 0;
        for (String part : parts) {
            value = (value << 8) | Integer.parseInt(part);
        }
        return value;
    }

    /** Адрес, по которому можно понять страну сервера. Частные, fake-ip и служебные диапазоны — нет. */
    static boolean isPublic(String ip) {
        if (!isIpv4(ip)) {
            return false;
        }
        int value = toInt(ip);
        int a = (value >>> 24) & 255;
        int b = (value >>> 16) & 255;
        int c = (value >>> 8) & 255;
        if (a == 0 || a == 10 || a == 127 || a >= 224) {
            return false;
        }
        if (a == 100 && b >= 64 && b <= 127) {
            return false;
        }
        if (a == 169 && b == 254) {
            return false;
        }
        if (a == 172 && b >= 16 && b <= 31) {
            return false;
        }
        if (a == 192 && b == 168) {
            return false;
        }
        if (a == 192 && b == 0 && (c == 0 || c == 2)) {
            return false;
        }
        if (a == 192 && b == 88 && c == 99) {
            return false;
        }
        if (a == 198 && (b == 18 || b == 19)) {
            return false;
        }
        if (a == 198 && b == 51 && c == 100) {
            return false;
        }
        if (a == 203 && b == 0 && c == 113) {
            return false;
        }
        return true;
    }
}
