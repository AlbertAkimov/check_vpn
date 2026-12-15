package check.vpn;

import java.io.IOException;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

final class WinCollector {
    String watchKey() throws IOException, InterruptedException {
        String root = System.getenv("SystemRoot");
        if (root == null || root.isBlank()) {
            root = "C:\\Windows";
        }
        String ras = runQuiet(root + "\\System32\\rasdial.exe");
        String route = runQuiet(root + "\\System32\\route.exe", "print", "-4");
        String tasks = runQuiet(root + "\\System32\\tasklist.exe", "/FO", "CSV", "/NH");
        String interfaces = runQuiet(root + "\\System32\\netsh.exe", "interface", "show", "interface");
        return fingerprint(ras, route, tasks, interfaces);
    }

    static String fingerprint(String ras, String route, String tasks) {
        return fingerprint(ras, route, tasks, "");
    }

    static String fingerprint(String ras, String route, String tasks, String interfaces) {
        StringBuilder key = new StringBuilder();
        if (ras != null) {
            key.append(ras.trim()).append('\n');
        }
        if (route != null) {
            for (String line : route.split("\\R")) {
                String trimmed = line.trim();
                if (trimmed.startsWith("0.0.0.0")) {
                    key.append(trimmed).append('\n');
                }
            }
        }
        if (tasks != null) {
            for (String line : tasks.split("\\R")) {
                if (interestingImage(line)) {
                    key.append(line.trim()).append('\n');
                }
            }
        }
        if (interfaces != null) {
            for (String line : interfaces.split("\\R")) {
                String lower = line.toLowerCase(Locale.ROOT);
                if (lower.contains("openvpn") || lower.contains("tap-") || lower.contains("wintun")
                        || lower.contains("happ") || lower.contains("sing-box") || lower.contains("wireguard")) {
                    key.append(line.trim()).append('\n');
                }
            }
        }
        return key.toString();
    }

    static boolean interestingImage(String line) {
        String lower = line == null ? "" : line.toLowerCase(Locale.ROOT);
        return lower.contains("xray.exe")
                || lower.contains("sing-box.exe")
                || lower.contains("tun2proxy")
                || lower.contains("udpgw-server.exe")
                || lower.contains("hysteria.exe")
                || lower.contains("\"openvpn.exe\"");
    }

    private static Charset oem;

    private static String runUtf8(String... cmd) {
        try {
            return Commander.run(Duration.ofSeconds(8), StandardCharsets.UTF_8, cmd).out();
        } catch (Exception e) {
            return "";
        }
    }

    private static String runQuiet(String... cmd) {
        try {
            return Commander.run(Duration.ofSeconds(8), consoleCharset(), cmd).out();
        } catch (Exception e) {
            return "";
        }
    }

    /** rasdial и tasklist пишут в кодировке консоли, не в UTF-8. */
    static Charset consoleCharset() {
        Charset cached = oem;
        if (cached != null) {
            return cached;
        }
        Charset found = Charset.defaultCharset();
        try {
            String root = System.getenv("SystemRoot");
            if (root == null || root.isBlank()) {
                root = "C:\\Windows";
            }
            String text = Commander.run(Duration.ofSeconds(3), Charset.forName("Cp866"), root + "\\System32\\chcp.com").out();
            Matcher matcher = Pattern.compile("(\\d+)").matcher(text);
            String page = null;
            while (matcher.find()) {
                page = matcher.group(1);
            }
            if (page != null) {
                found = Charset.forName("Cp" + page);
            }
        } catch (Exception ignored) {
            found = Charset.defaultCharset();
        }
        oem = found;
        return found;
    }

    private static final String FAST = """
            $ErrorActionPreference = 'SilentlyContinue'
            [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
            Get-Process | Where-Object { $_.ProcessName -match '^(xray|sing-box|tun2proxy-bin|udpgw-server|hysteria|openvpn)$' } | ForEach-Object {
              $path = $_.ProcessName + '.exe'
              try { if ($_.Path) { $path = $_.Path } } catch {}
              "PROC`t$($_.Id)`t0`t$path`t$path"
            }
            Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | ForEach-Object {
              $n = ($_.Name -replace "[`t`r`n]", ' ')
              $d = ($_.InterfaceDescription -replace "[`t`r`n]", ' ')
              "ADAPTER`t$n`t$d`tup"
            }
            Get-NetIPAddress -AddressFamily IPv4 | ForEach-Object { "ADDR`t$($_.InterfaceAlias)`t$($_.IPAddress)" }
            Get-NetRoute -AddressFamily IPv4 | Where-Object {
              $_.DestinationPrefix -eq '0.0.0.0/0' -or $_.DestinationPrefix -eq '0.0.0.0/1' -or $_.DestinationPrefix -eq '128.0.0.0/1'
            } | ForEach-Object { "ROUTE`t$($_.InterfaceAlias)" }
            """;

    Facts collect() throws IOException, InterruptedException {
        String root = System.getenv("SystemRoot");
        if (root == null || root.isBlank()) {
            root = "C:\\Windows";
        }
        String system = root + "\\System32\\";
        ExecutorService pool = Executors.newFixedThreadPool(4, runnable -> {
            Thread thread = new Thread(runnable, "check-win");
            thread.setDaemon(true);
            return thread;
        });
        try {
            Future<String> tasks = pool.submit(() -> runQuiet(system + "tasklist.exe", "/FO", "CSV", "/NH"));
            Future<String> net = pool.submit(() -> runQuiet(system + "netstat.exe", "-n", "-o", "-p", "TCP"));
            Future<String> ras = pool.submit(() -> runQuiet(system + "rasdial.exe"));
            Future<String> extra = pool.submit(() -> runUtf8(powershell(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", FAST));
            String tasklist = await(tasks, 4);
            String netstat = await(net, 4);
            String dial = await(ras, 4);
            String powershell = await(extra, 4);
            return parse(merge(tasklist, netstat, powershell, dial));
        } finally {
            pool.shutdownNow();
        }
    }

    private static String await(Future<String> future, int seconds) throws InterruptedException {
        try {
            String value = future.get(seconds, TimeUnit.SECONDS);
            return value == null ? "" : value;
        } catch (TimeoutException e) {
            future.cancel(true);
            return "";
        } catch (InterruptedException e) {
            future.cancel(true);
            Thread.currentThread().interrupt();
            throw e;
        } catch (Exception e) {
            return "";
        }
    }

    static String merge(String tasklist, String netstat, String powershell) {
        return merge(tasklist, netstat, powershell, "");
    }

    static String merge(String tasklist, String netstat, String powershell, String ras) {
        StringBuilder text = new StringBuilder();
        boolean procs = powershell != null && powershell.contains("PROC\t");
        if (powershell != null) {
            for (String line : powershell.split("\\R")) {
                if (line.startsWith("PROC\t") || line.startsWith("ADAPTER\t") || line.startsWith("ADDR\t") || line.startsWith("ROUTE\t")) {
                    text.append(line).append('\n');
                }
            }
        }
        if (!procs) {
            appendTasklist(tasklist, text);
        }
        appendNetstat(netstat, text);
        appendRas(ras, text);
        return text.toString();
    }

    static boolean readable(String name) {
        if (name == null || name.isBlank()) {
            return false;
        }
        for (int i = 0; i < name.length(); i++) {
            char ch = name.charAt(i);
            if (ch == '\uFFFD' || Character.isISOControl(ch) || ch > 0x04FF) {
                return false;
            }
        }
        return true;
    }

    static void appendRas(String ras, StringBuilder text) {
        if (ras == null || ras.isBlank()) {
            return;
        }
        String lower = ras.toLowerCase(Locale.ROOT);
        if (lower.contains("no connection") || lower.contains("нет подключ")) {
            return;
        }
        for (String raw : ras.split("\\R")) {
            String name = raw.trim();
            if (name.isEmpty()) {
                continue;
            }
            String line = name.toLowerCase(Locale.ROOT);
            if (line.contains("connected") || line.contains("подключ") || line.contains("command")
                    || line.contains("команда") || line.contains("success") || line.contains("успеш")) {
                continue;
            }
            if (!readable(name)) {
                continue;
            }
            text.append("RAS\t").append(name).append("\tConnected\t\n");
        }
    }

    static void appendTasklist(String csv, StringBuilder text) {
        if (csv == null) {
            return;
        }
        for (String line : csv.split("\\R")) {
            if (!interestingImage(line)) {
                continue;
            }
            List<String> cols = splitCsv(line);
            if (cols.size() < 2) {
                continue;
            }
            String image = cols.get(0);
            String pid = cols.get(1);
            text.append("PROC\t").append(pid).append("\t0\t").append(image).append('\t').append(image).append('\n');
        }
    }

    static void appendNetstat(String netstat, StringBuilder text) {
        if (netstat == null) {
            return;
        }
        for (String raw : netstat.split("\\R")) {
            String line = raw.trim();
            if (!line.regionMatches(true, 0, "TCP", 0, 3)) {
                continue;
            }
            String[] parts = line.split("\\s+");
            if (parts.length < 5 || !established(parts[3])) {
                continue;
            }
            String local = host(parts[1]);
            String remote = host(parts[2]);
            if (!Ip.isIpv4(local) || !Ip.isIpv4(remote)) {
                continue;
            }
            text.append("SOCK\t").append(parts[4]).append('\t').append(local).append('\t')
                    .append(remote).append('\t').append(port(parts[2])).append('\n');
        }
    }

    static boolean established(String state) {
        String upper = state == null ? "" : state.toUpperCase(Locale.ROOT);
        if (upper.contains("ESTABL") || upper.contains("УСТАНОВ") || upper.contains("HERGESTELL") || upper.contains("ETABL")) {
            return true;
        }
        return !(upper.contains("LISTEN") || upper.contains("ПРОСЛ") || upper.contains("WAIT")
                || upper.contains("ОЖИД") || upper.contains("CLOSE") || upper.contains("ЗАКР")
                || upper.contains("SYN") || upper.contains("FIN"));
    }

    private static String host(String endpoint) {
        int colon = endpoint.lastIndexOf(':');
        if (colon <= 0) {
            return endpoint;
        }
        return endpoint.substring(0, colon);
    }

    private static String port(String endpoint) {
        int colon = endpoint.lastIndexOf(':');
        if (colon < 0 || colon + 1 >= endpoint.length()) {
            return "0";
        }
        return endpoint.substring(colon + 1);
    }

    private static List<String> splitCsv(String line) {
        List<String> cols = new ArrayList<>();
        StringBuilder current = new StringBuilder();
        boolean quote = false;
        for (int i = 0; i < line.length(); i++) {
            char ch = line.charAt(i);
            if (ch == '"') {
                quote = !quote;
            } else if (ch == ',' && !quote) {
                cols.add(current.toString().trim());
                current.setLength(0);
            } else {
                current.append(ch);
            }
        }
        if (!current.isEmpty()) {
            cols.add(current.toString().trim());
        }
        return cols;
    }

    static String powershell() {
        String root = System.getenv("SystemRoot");
        if (root != null) {
            return root + "\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
        }
        return "powershell.exe";
    }

    static Facts parse(String text) {
        Facts facts = new Facts();
        List<Adapter> adapters = new ArrayList<>();
        List<Addr> addrs = new ArrayList<>();
        List<String> routes = new ArrayList<>();
        for (String line : text.split("\\R")) {
            if (line.isBlank()) {
                continue;
            }
            String[] parts = line.split("\t", -1);
            switch (parts[0]) {
                case "PROC" -> {
                    if (parts.length >= 4) {
                        int pid = number(parts[1]);
                        int ppid = number(parts[2]);
                        String exe = parts[3];
                        String command = parts.length >= 5 ? parts[4] : "";
                        if (pid > 0) {
                            facts.procs.add(new Facts.Proc(pid, ppid, exe, command));
                        }
                    }
                }
                case "SOCK" -> {
                    if (parts.length >= 5 && Ip.isIpv4(parts[2]) && Ip.isIpv4(parts[3])) {
                        facts.socks.add(new Facts.Sock(number(parts[1]), parts[2], parts[3], number(parts[4])));
                    }
                }
                case "RAS" -> {
                    if (parts.length >= 4) {
                        Facts.Service service = new Facts.Service();
                        service.name = parts[1];
                        service.bundle = "windows-ras";
                        service.state = parts[2];
                        service.remote = parts[3];
                        facts.services.add(service);
                    }
                }
                case "ADAPTER" -> {
                    if (parts.length >= 4) {
                        adapters.add(new Adapter(parts[1], parts[2], "up".equalsIgnoreCase(parts[3])));
                    }
                }
                case "ADDR" -> {
                    if (parts.length >= 3) {
                        addrs.add(new Addr(parts[1], parts[2]));
                    }
                }
                case "ROUTE" -> {
                    if (parts.length >= 2 && !parts[1].isBlank()) {
                        routes.add(parts[1]);
                    }
                }
                default -> {
                }
            }
        }
        List<String> virtual = new ArrayList<>();
        List<String> work = new ArrayList<>();
        for (Adapter adapter : adapters) {
            if (workAdapter(adapter.name, adapter.description)) {
                work.add(adapter.name);
            } else if (vpnAdapter(adapter.name, adapter.description)) {
                virtual.add(adapter.name);
            }
        }
        for (Addr addr : addrs) {
            if (!Ip.isIpv4(addr.ip) || addr.ip.startsWith("127.") || addr.ip.startsWith("169.254.")) {
                continue;
            }
            if (!virtual.contains(addr.iface) && !work.contains(addr.iface)) {
                facts.physicalIps.add(addr.ip);
            }
        }
        for (String route : routes) {
            if (virtual.contains(route) && !facts.tunnelDefaultIfaces.contains(route)) {
                facts.tunnelDefaultIfaces.add(route);
            }
            if (work.contains(route) && !facts.workTunnelIfaces.contains(route)) {
                facts.workTunnelIfaces.add(route);
            }
        }
        return facts;
    }

    static boolean workAdapter(String name, String description) {
        String text = ((name == null ? "" : name) + " " + (description == null ? "" : description))
                .toLowerCase(Locale.ROOT);
        if (text.contains("wan miniport")) {
            return false;
        }
        return text.contains("openvpn") || text.contains("tap-windows");
    }

    static boolean vpnAdapter(String name, String description) {
        String text = ((name == null ? "" : name) + " " + (description == null ? "" : description))
                .toLowerCase(Locale.ROOT);
        if (text.contains("openvpn") || text.contains("tap-windows") || text.contains("wan miniport")) {
            return false;
        }
        String[] keys = {
                "wintun", "wireguard", "anyconnect", "globalprotect", "fortinet", "forticlient",
                "pulse secure", "palo alto", "tailscale", "zerotier", "amnezia", "outline", "happ",
                "warp", "nordlynx", "mullvad", "proton", "tunnelbear", "softether", "openconnect",
                "netextender", "radmin", "hamachi", "netbird", "cloudflare", "sing-box", "xray", "clash"
        };
        for (String key : keys) {
            if (text.contains(key)) {
                return true;
            }
        }
        return false;
    }

    private static int number(String raw) {
        try {
            return Integer.parseInt(raw.trim());
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    private record Adapter(String name, String description, boolean up) {
    }

    private record Addr(String iface, String ip) {
    }
}
