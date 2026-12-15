package check.vpn;

import java.io.IOException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

final class MacCollector {
    private static final Pattern SERVICE = Pattern.compile(
            "^\\*?\\s+\\(([^)]+)\\)\\s+.*?\"([^\"]+)\"\\s+\\[([^\\]]+)]\\s*$");
    private static final Pattern PS = Pattern.compile("^\\s*(\\d+)\\s+(\\d+)\\s+(.*)$");
    private static final Pattern LSOF = Pattern.compile(
            "^\\S+\\s+(\\d+)\\s+\\S+\\s+\\S+\\s+IPv[46]\\s+\\S+\\s+\\S+\\s+(?:TCP|UDP)\\s+"
                    + "(\\d+\\.\\d+\\.\\d+\\.\\d+):\\d+->(\\d+\\.\\d+\\.\\d+\\.\\d+):(\\d+).*");

    /** Лёгкий отпечаток сети: без lsof и ps. Меняется, когда VPN подключается или отваливается. */
    String watchKey() throws IOException, InterruptedException {
        String services = run("/usr/sbin/scutil", "--nc", "list");
        String routes = run("/usr/sbin/netstat", "-rn", "-f", "inet");
        Commander.Result openvpn = Commander.run(Duration.ofSeconds(3), "/usr/bin/pgrep", "-x", "openvpn");
        String pids = openvpn.code() == 0 ? openvpn.out().trim() : "";
        return fingerprint(services, routes, pids);
    }

    static String fingerprint(String serviceList, String routeTable, String openvpnPids) {
        StringBuilder key = new StringBuilder();
        for (Facts.Service service : parseServiceList(serviceList == null ? "" : serviceList)) {
            if (!SnapshotBuilder.active(service.state) || SnapshotBuilder.apple(service)) {
                continue;
            }
            key.append(service.state).append('|').append(service.name).append('|').append(service.bundle).append('\n');
        }
        Facts routes = new Facts();
        parseRoutes(routeTable == null ? "" : routeTable, routes);
        for (String iface : routes.tunnelDefaultIfaces) {
            key.append("tun|").append(iface).append('\n');
        }
        key.append("ovpn|").append(openvpnPids == null ? "" : openvpnPids.trim());
        return key.toString();
    }

    Facts collect() throws IOException, InterruptedException {
        Facts facts = new Facts();
        parseIfconfig(run("/sbin/ifconfig"), facts);
        parseRoutes(run("/usr/sbin/netstat", "-rn", "-f", "inet"), facts);
        for (Facts.Service service : parseServiceList(run("/usr/sbin/scutil", "--nc", "list"))) {
            if (!SnapshotBuilder.active(service.state) || SnapshotBuilder.apple(service)) {
                continue;
            }
            applyStatus(service, run("/usr/sbin/scutil", "--nc", "status", service.name));
            facts.services.add(service);
        }
        parsePs(run("/bin/ps", "-axww", "-o", "pid=,ppid=,command="), facts);
        parseLsof(run("/usr/sbin/lsof", "-nP", "-iTCP", "-iUDP"), facts);
        return facts;
    }

    private static String run(String... cmd) throws IOException, InterruptedException {
        return Commander.run(Duration.ofSeconds(12), cmd).out();
    }

    static void parseIfconfig(String text, Facts facts) {
        boolean physical = false;
        for (String line : text.split("\\R")) {
            if (!line.isEmpty() && !Character.isWhitespace(line.charAt(0))) {
                int colon = line.indexOf(':');
                String name = colon > 0 ? line.substring(0, colon) : line;
                physical = name.startsWith("en") || name.startsWith("eth") || name.startsWith("wlan") || name.startsWith("wl");
                continue;
            }
            String trimmed = line.trim();
            if (!trimmed.startsWith("inet ")) {
                continue;
            }
            String[] parts = trimmed.split("\\s+");
            if (parts.length < 2 || !Ip.isIpv4(parts[1])) {
                continue;
            }
            String ip = parts[1];
            if (physical && !ip.startsWith("127.") && !ip.startsWith("169.254.")) {
                facts.physicalIps.add(ip);
            }
        }
    }

    static void parseRoutes(String text, Facts facts) {
        for (String line : text.split("\\R")) {
            String[] parts = line.trim().split("\\s+");
            if (parts.length < 4) {
                continue;
            }
            String dest = parts[0];
            if (!dest.equals("default") && !dest.equals("0/1") && !dest.equals("0.0.0.0/1")
                    && !dest.equals("128.0/1") && !dest.equals("128.0.0.0/1")) {
                continue;
            }
            String iface = parts[3];
            if ((iface.startsWith("utun") || iface.startsWith("tun") || iface.startsWith("tap")
                    || iface.startsWith("ppp") || iface.startsWith("ipsec") || iface.startsWith("wg"))
                    && !facts.tunnelDefaultIfaces.contains(iface)) {
                facts.tunnelDefaultIfaces.add(iface);
            }
        }
    }

    static List<Facts.Service> parseServiceList(String text) {
        List<Facts.Service> services = new ArrayList<>();
        for (String line : text.split("\\R")) {
            Matcher matcher = SERVICE.matcher(line.trim());
            if (!matcher.matches()) {
                continue;
            }
            Facts.Service service = new Facts.Service();
            service.state = matcher.group(1);
            service.name = matcher.group(2);
            service.bundle = matcher.group(3);
            services.add(service);
        }
        return services;
    }

    static void applyStatus(Facts.Service service, String status) {
        for (String raw : status.split("\\R")) {
            String line = raw.trim();
            int colon = line.indexOf(':');
            if (colon < 0) {
                continue;
            }
            String key = line.substring(0, colon).trim();
            String value = line.substring(colon + 1).trim();
            switch (key) {
                case "InterfaceName" -> {
                    if (service.iface.isEmpty()) {
                        service.iface = value;
                    }
                }
                case "SessionPID" -> {
                    try {
                        service.sessionPid = Integer.parseInt(value);
                    } catch (NumberFormatException ignored) {
                        service.sessionPid = -1;
                    }
                }
                case "RemoteAddress", "ServerAddress" -> {
                    if (Ip.isPublic(value)) {
                        service.remote = value;
                    } else if (service.remote.isEmpty()) {
                        service.remote = value;
                    }
                }
                default -> {
                }
            }
        }
    }

    static void parsePs(String text, Facts facts) {
        for (String line : text.split("\\R")) {
            Matcher matcher = PS.matcher(line);
            if (!matcher.matches()) {
                continue;
            }
            facts.procs.add(new Facts.Proc(
                    Integer.parseInt(matcher.group(1)),
                    Integer.parseInt(matcher.group(2)),
                    "",
                    matcher.group(3).trim()));
        }
    }

    static void parseLsof(String text, Facts facts) {
        for (String line : text.split("\\R")) {
            Matcher matcher = LSOF.matcher(line.trim());
            if (!matcher.matches()) {
                continue;
            }
            facts.socks.add(new Facts.Sock(
                    Integer.parseInt(matcher.group(1)),
                    matcher.group(2),
                    matcher.group(3),
                    Integer.parseInt(matcher.group(4))));
        }
    }
}
