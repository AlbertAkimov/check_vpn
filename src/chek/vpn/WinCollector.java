package chek.vpn;

import java.io.IOException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

final class WinCollector {
    private static final String SCRIPT = """
            $ErrorActionPreference = 'SilentlyContinue'
            [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
            $OutputEncoding = [System.Text.Encoding]::UTF8
            Get-CimInstance Win32_Process | ForEach-Object {
              $path = $_.ExecutablePath
              if (-not $path) { $path = $_.Name }
              if (-not $path) { $path = '' }
              $cl = $_.CommandLine
              if (-not $cl) { $cl = '' }
              $path = ($path -replace "[`t`r`n]", ' ')
              $cl = ($cl -replace "[`t`r`n]", ' ')
              "PROC`t$($_.ProcessId)`t$($_.ParentProcessId)`t$path`t$cl"
            }
            Get-NetTCPConnection -State Established | ForEach-Object {
              "SOCK`t$($_.OwningProcess)`t$($_.LocalAddress)`t$($_.RemoteAddress)`t$($_.RemotePort)"
            }
            Get-VpnConnection | ForEach-Object {
              $name = ($_.Name -replace "[`t`r`n]", ' ')
              $server = ($_.ServerAddress -replace "[`t`r`n]", ' ')
              "RAS`t$name`t$($_.ConnectionStatus)`t$server"
            }
            Get-NetAdapter | ForEach-Object {
              $n = ($_.Name -replace "[`t`r`n]", ' ')
              $d = ($_.InterfaceDescription -replace "[`t`r`n]", ' ')
              $up = 'down'
              if ($_.Status -eq 'Up') { $up = 'up' }
              "ADAPTER`t$n`t$d`t$up"
            }
            Get-NetIPAddress -AddressFamily IPv4 | ForEach-Object {
              "ADDR`t$($_.InterfaceAlias)`t$($_.IPAddress)"
            }
            Get-NetRoute -AddressFamily IPv4 | Where-Object {
              $_.DestinationPrefix -eq '0.0.0.0/0' -or $_.DestinationPrefix -eq '0.0.0.0/1' -or $_.DestinationPrefix -eq '128.0.0.0/1'
            } | ForEach-Object {
              "ROUTE`t$($_.InterfaceAlias)"
            }
            """;

    String watchKey() throws IOException, InterruptedException {
        String root = System.getenv("SystemRoot");
        if (root == null || root.isBlank()) {
            root = "C:\\Windows";
        }
        String ras = runQuiet(root + "\\System32\\rasdial.exe");
        String route = runQuiet(root + "\\System32\\route.exe", "print", "-4");
        String tasks = runQuiet(root + "\\System32\\tasklist.exe", "/FI", "IMAGENAME eq openvpn.exe", "/FO", "CSV", "/NH");
        return fingerprint(ras, route, tasks);
    }

    static String fingerprint(String ras, String route, String tasks) {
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
            key.append(tasks.trim());
        }
        return key.toString();
    }

    private static String runQuiet(String... cmd) {
        try {
            return Commander.run(Duration.ofSeconds(8), cmd).out();
        } catch (Exception e) {
            return "";
        }
    }

    Facts collect() throws IOException, InterruptedException {
        String powershell = powershell();
        Commander.Result result = Commander.run(Duration.ofSeconds(25),
                powershell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", SCRIPT);
        return parse(result.out());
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
