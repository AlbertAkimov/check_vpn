package check.vpn;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

final class SnapshotBuilder {
    @FunctionalInterface
    interface Resolver {
        List<String> resolve(String host);
    }

    @FunctionalInterface
    interface TextFile {
        String read(String path);
    }

    static final Resolver NO_DNS = host -> List.of();
    static final TextFile NO_FILES = path -> null;

    private static final Pattern CONFIG_ARG = Pattern.compile(
            "(?i)(?:--config(?:-file)?|-c)(?:=|\\s+)(?:\"([^\"]+)\"|(\\S+))");
    private static final Pattern REMOTE_ARG = Pattern.compile(
            "(?i)--remote(?:=|\\s+)(?:\"([^\"]+)\"|(\\S+))");
    private static final Pattern CONFIG_REMOTE = Pattern.compile("(?i)^\\s*remote\\s+\"?([^\\s\"]+)\"?");
    private static final Set<String> DENY = Set.of(
            "java", "javaw", "kernel_task", "launchd", "systemd", "svchost", "system", "windowserver",
            "mdnsresponder", "trustd", "nsurlsessiond", "symptomsd", "configd", "finder", "explorer",
            "dwm", "csrss", "lsass", "services", "wininit", "winlogon", "smss", "registry",
            "chrome", "chromium", "firefox", "safari", "msedge", "edge", "arc", "brave", "opera",
            "yandex", "discord", "slack", "teams", "zoom", "spotify", "telegram", "cursor", "code",
            "electron", "powershell", "cmd", "bash", "zsh", "osascript", "scutil");
    private static final Set<String> VPN_CLIENTS = Set.of(
            "sing-box", "xray", "xray-core", "v2ray", "v2rayn", "hysteria",
            "clash", "clash-meta", "nekoray", "nekobox", "hiddify", "wireguard",
            "amneziawg", "outline", "tun2socks");

    private SnapshotBuilder() {
    }

    static Picture build(Facts facts, Config config, Resolver dns, TextFile files) {
        List<Detected> openvpns = detectOpenVpn(facts, files);
        List<WorkVpn> work = new ArrayList<>();
        Set<Integer> workPids = new LinkedHashSet<>();
        List<Detected> personalOpenVpn = new ArrayList<>();

        for (Detected vpn : openvpns) {
            String socketIp = dominant(facts, Set.of(vpn.pid)).ip();
            Match match = matchWork(config, dns, vpn.hosts, socketIp);
            String server = socketIp != null ? socketIp : firstPublic(vpn.hosts, dns);
            if (match != Match.NO) {
                workPids.add(vpn.pid);
                work.add(new WorkVpn(vpn.pid, "OpenVPN", server));
            } else {
                personalOpenVpn.add(vpn);
            }
        }
        if (work.isEmpty() && !facts.workTunnelIfaces.isEmpty()
                && matchWork(config, dns, List.of(), null) != Match.NO) {
            work.add(new WorkVpn(0, "OpenVPN", null));
        }

        List<PersonalVpn> personal = new ArrayList<>();
        Set<Integer> covered = new HashSet<>(workPids);

        for (Facts.Service service : facts.services) {
            if (!active(service.state) || apple(service)) {
                continue;
            }
            Set<Integer> related = relatedPids(facts, service);
            String remoteIp = serverIp(service.remote, dns);
            if (remoteIp == null) {
                remoteIp = dominant(facts, related).ip();
            }
            if (looksLikeOpenVpn(service.name + " " + service.bundle)) {
                List<String> hosts = new ArrayList<>();
                if (service.remote != null && !service.remote.isBlank()) {
                    hosts.add(service.remote.trim());
                }
                if (matchWork(config, dns, hosts, remoteIp) != Match.NO) {
                    work.add(new WorkVpn(service.sessionPid, service.name, remoteIp));
                    covered.addAll(related);
                    if (service.sessionPid > 0) {
                        workPids.add(service.sessionPid);
                    }
                    continue;
                }
            }
            String kind = "windows-ras".equals(service.bundle) ? "ras" : "scutil";
            List<Integer> pids = killPids(facts, related, remoteIp);
            addPersonal(personal, new PersonalVpn(service.name, remoteIp, kind, service.name, pids), related);
            covered.addAll(related);
        }

        for (Detected vpn : personalOpenVpn) {
            if (covered.contains(vpn.pid)) {
                continue;
            }
            String server = dominant(facts, Set.of(vpn.pid)).ip();
            if (server == null) {
                server = firstPublic(vpn.hosts, dns);
            }
            addPersonal(personal, new PersonalVpn("OpenVPN", server, "kill", Integer.toString(vpn.pid), List.of(vpn.pid)),
                    Set.of(vpn.pid));
            covered.add(vpn.pid);
        }

        boolean tunnelUp = !facts.tunnelDefaultIfaces.isEmpty();
        for (Facts.Proc proc : facts.procs) {
            if (covered.contains(proc.pid) || skipGeneric(proc)) {
                continue;
            }
            boolean named = VPN_CLIENTS.contains(baseName(proc));
            boolean core = tunnelCore(proc);
            if (!tunnelUp && !named && !core) {
                continue;
            }
            Dom dom = dominant(facts, Set.of(proc.pid));
            if (core && dom.ip() == null) {
                dom = looseRemote(facts, proc.pid);
            }
            if (!core) {
                int need = named ? 1 : 6;
                double concentration = named ? 0.5 : 0.8;
                if (dom.ip() == null || dom.count() < need || dom.concentration() < concentration) {
                    continue;
                }
            }
            String name = core ? coreName(proc) : prettyName(proc);
            addPersonal(personal, new PersonalVpn(name, dom.ip(), "kill", Integer.toString(proc.pid), List.of(proc.pid)),
                    Set.of(proc.pid));
            covered.add(proc.pid);
        }

        return new Picture(List.copyOf(work), List.copyOf(personal));
    }

    private static void addPersonal(List<PersonalVpn> personal, PersonalVpn vpn, Set<Integer> pids) {
        for (int i = 0; i < personal.size(); i++) {
            PersonalVpn existing = personal.get(i);
            if (existing.name().equalsIgnoreCase(vpn.name())) {
                if (existing.serverIp() == null && vpn.serverIp() != null) {
                    personal.set(i, vpn);
                }
                return;
            }
            if (vpn.serverIp() != null && vpn.serverIp().equals(existing.serverIp())) {
                return;
            }
            for (int pid : existing.pids()) {
                if (pids.contains(pid)) {
                    return;
                }
            }
        }
        personal.add(vpn);
    }

    private static List<Detected> detectOpenVpn(Facts facts, TextFile files) {
        List<Detected> found = new ArrayList<>();
        for (Facts.Proc proc : facts.procs) {
            if (!isOpenVpnDaemon(proc)) {
                continue;
            }
            LinkedHashSet<String> hosts = new LinkedHashSet<>();
            hosts.addAll(remotesFromText(proc.command));
            for (String path : configPaths(proc.command)) {
                String text = files.read(path);
                if (text != null) {
                    hosts.addAll(remotesFromConfig(text));
                }
            }
            found.add(new Detected(proc.pid, List.copyOf(hosts)));
        }
        return found;
    }

    static boolean isOpenVpnDaemon(Facts.Proc proc) {
        if (fileEqualsOpenVpn(fileName(proc.exe)) || fileEqualsOpenVpn(executableFileName(proc.command))) {
            return true;
        }
        String command = proc.command;
        return command.contains("/openvpn ")
                || command.endsWith("/openvpn")
                || command.contains("\\openvpn.exe")
                || command.toLowerCase(Locale.ROOT).contains("openvpn.exe");
    }

    static String executableFileName(String command) {
        if (command == null || command.isBlank()) {
            return "";
        }
        String token;
        String trimmed = command.trim();
        if (trimmed.startsWith("\"")) {
            int end = trimmed.indexOf('"', 1);
            token = end > 1 ? trimmed.substring(1, end) : trimmed;
        } else {
            token = trimmed.split("\\s+", 2)[0];
        }
        return fileName(token);
    }

    static String fileName(String path) {
        if (path == null || path.isBlank()) {
            return "";
        }
        String trimmed = path.trim();
        if (trimmed.startsWith("\"")) {
            int end = trimmed.indexOf('"', 1);
            if (end > 1) {
                trimmed = trimmed.substring(1, end);
            }
        }
        int slash = Math.max(trimmed.lastIndexOf('/'), trimmed.lastIndexOf('\\'));
        String file = slash >= 0 ? trimmed.substring(slash + 1) : trimmed;
        int space = file.indexOf(' ');
        if (space > 0) {
            file = file.substring(0, space);
        }
        return file;
    }

    private static boolean fileEqualsOpenVpn(String file) {
        String lower = file.toLowerCase(Locale.ROOT);
        return lower.equals("openvpn") || lower.equals("openvpn.exe");
    }

    static List<String> configPaths(String command) {
        List<String> paths = new ArrayList<>();
        Matcher matcher = CONFIG_ARG.matcher(command);
        while (matcher.find()) {
            String path = matcher.group(1) != null ? matcher.group(1) : matcher.group(2);
            if (path != null && !path.isBlank()) {
                paths.add(path);
            }
        }
        return paths;
    }

    static List<String> remotesFromText(String command) {
        List<String> hosts = new ArrayList<>();
        Matcher matcher = REMOTE_ARG.matcher(command);
        while (matcher.find()) {
            String host = matcher.group(1) != null ? matcher.group(1) : matcher.group(2);
            if (host != null && !host.isBlank()) {
                hosts.add(host);
            }
        }
        return hosts;
    }

    static List<String> remotesFromConfig(String text) {
        List<String> hosts = new ArrayList<>();
        for (String raw : text.split("\\R")) {
            String line = raw.trim();
            if (line.isEmpty() || line.startsWith("#") || line.startsWith(";")) {
                continue;
            }
            Matcher matcher = CONFIG_REMOTE.matcher(line);
            if (matcher.find()) {
                hosts.add(matcher.group(1));
            }
        }
        return hosts;
    }

    private enum Match {YES, NO, UNKNOWN}

    private static Match matchWork(Config config, Resolver dns, List<String> hosts, String socketIp) {
        if (config.workRemotes.isEmpty()) {
            return Match.YES;
        }
        LinkedHashSet<String> ids = new LinkedHashSet<>();
        if (socketIp != null) {
            ids.add(socketIp);
        }
        for (String host : hosts) {
            if (host == null || host.isBlank()) {
                continue;
            }
            ids.add(host.trim());
            if (!Ip.isIpv4(host) && host.contains(".")) {
                ids.addAll(dns.resolve(host.trim()));
            }
        }
        if (ids.isEmpty()) {
            return Match.UNKNOWN;
        }
        for (String want : config.workRemotes) {
            for (String id : ids) {
                if (id.equalsIgnoreCase(want)) {
                    return Match.YES;
                }
            }
            if (!Ip.isIpv4(want) && want.contains(".")) {
                for (String ip : dns.resolve(want)) {
                    if (ids.contains(ip)) {
                        return Match.YES;
                    }
                }
            }
        }
        return Match.NO;
    }

    private static String firstPublic(List<String> hosts, Resolver dns) {
        for (String host : hosts) {
            String ip = serverIp(host, dns);
            if (ip != null) {
                return ip;
            }
        }
        return null;
    }

    private static String serverIp(String remote, Resolver dns) {
        if (remote == null || remote.isBlank()) {
            return null;
        }
        String trimmed = remote.trim();
        if (Ip.isPublic(trimmed)) {
            return trimmed;
        }
        if (Ip.isIpv4(trimmed) || !trimmed.contains(".")) {
            return null;
        }
        for (String ip : dns.resolve(trimmed)) {
            if (Ip.isPublic(ip)) {
                return ip;
            }
        }
        return null;
    }

    static boolean active(String state) {
        String lower = state == null ? "" : state.toLowerCase(Locale.ROOT);
        if (lower.contains("disconnect")) {
            return false;
        }
        return lower.contains("connect") || lower.contains("reassert");
    }

    static boolean apple(Facts.Service service) {
        String text = (service.bundle + " " + service.name).toLowerCase(Locale.ROOT);
        return text.contains("com.apple.") || text.contains("apple.networkextension");
    }

    private static boolean looksLikeOpenVpn(String text) {
        return text.toLowerCase(Locale.ROOT).contains("openvpn");
    }

    private static Set<Integer> relatedPids(Facts facts, Facts.Service service) {
        Set<Integer> ids = new LinkedHashSet<>();
        if (service.sessionPid > 0) {
            ids.add(service.sessionPid);
        }
        String name = service.name == null ? "" : service.name.toLowerCase(Locale.ROOT);
        String bundle = service.bundle == null ? "" : service.bundle.toLowerCase(Locale.ROOT);
        int colon = bundle.lastIndexOf(':');
        if (colon >= 0 && colon + 1 < bundle.length()) {
            bundle = bundle.substring(colon + 1);
        }
        for (Facts.Proc proc : facts.procs) {
            String haystack = proc.haystack();
            if (name.length() >= 4 && haystack.contains(name)) {
                ids.add(proc.pid);
            } else if (bundle.length() >= 6 && haystack.contains(bundle)) {
                ids.add(proc.pid);
            }
        }
        boolean grew = true;
        while (grew) {
            grew = false;
            for (Facts.Proc proc : facts.procs) {
                if (ids.contains(proc.ppid) && ids.add(proc.pid)) {
                    grew = true;
                }
            }
        }
        return ids;
    }

    private static List<Integer> killPids(Facts facts, Set<Integer> related, String serverIp) {
        if (serverIp == null) {
            return List.of();
        }
        List<Integer> owners = new ArrayList<>();
        for (Facts.Sock sock : facts.socks) {
            if (related.contains(sock.pid) && serverIp.equals(sock.remoteIp) && sock.pid > 10 && !owners.contains(sock.pid)) {
                owners.add(sock.pid);
            }
        }
        return owners;
    }

    private static boolean skipGeneric(Facts.Proc proc) {
        if (proc.pid <= 10 || isOpenVpnDaemon(proc)) {
            return true;
        }
        String haystack = proc.haystack();
        if (haystack.contains("/system/") || haystack.contains("com.apple.") || haystack.contains("\\windows\\system32\\")) {
            return true;
        }
        String base = baseName(proc);
        return DENY.contains(base);
    }

    private static boolean tunnelCore(Facts.Proc proc) {
        String base = baseName(proc);
        return base.equals("xray") || base.equals("xray-core") || base.equals("sing-box")
                || base.equals("tun2proxy-bin") || base.equals("udpgw-server") || base.equals("hysteria");
    }

    /** xray и sing-box из папки Happ — это и есть подключённый Happ, а не окно Happ.exe. */
    private static String coreName(Facts.Proc proc) {
        String path = (proc.exe + " " + proc.command).toLowerCase(Locale.ROOT);
        if (path.contains("happ") || path.contains("flyfrog")) {
            return "Happ";
        }
        return prettyName(proc);
    }

    private static String prettyName(Facts.Proc proc) {
        String base = baseName(proc);
        if (base.isBlank()) {
            return "VPN";
        }
        return Character.toUpperCase(base.charAt(0)) + base.substring(1);
    }

    private static String baseName(Facts.Proc proc) {
        String file = fileName(proc.exe.isBlank() ? executableFileName(proc.command) : proc.exe);
        String lower = file.toLowerCase(Locale.ROOT);
        if (lower.endsWith(".exe")) {
            lower = lower.substring(0, lower.length() - 4);
        }
        return lower;
    }

    private static Dom dominant(Facts facts, Set<Integer> pids) {
        Map<String, Integer> counts = new HashMap<>();
        int total = 0;
        if (!pids.isEmpty()) {
            for (Facts.Sock sock : facts.socks) {
                if (!pids.contains(sock.pid) || !localOk(facts, sock.localIp) || !Ip.isPublic(sock.remoteIp)) {
                    continue;
                }
                if (sock.remotePort == 53 || sock.remotePort == 123 || sock.remotePort == 853) {
                    continue;
                }
                counts.merge(sock.remoteIp, 1, Integer::sum);
                total++;
            }
        }
        String best = null;
        int bestCount = 0;
        for (Map.Entry<String, Integer> entry : counts.entrySet()) {
            if (entry.getValue() > bestCount) {
                best = entry.getKey();
                bestCount = entry.getValue();
            }
        }
        return new Dom(best, bestCount, total);
    }

    /** Сокет ядра VPN иногда висит не на адресе сетевой карты. Берём его, если адрес один. */
    private static Dom looseRemote(Facts facts, int pid) {
        Map<String, Integer> counts = new HashMap<>();
        int total = 0;
        for (Facts.Sock sock : facts.socks) {
            if (sock.pid != pid || !Ip.isIpv4(sock.localIp) || sock.localIp.startsWith("127.")) {
                continue;
            }
            if (!Ip.isPublic(sock.remoteIp) || sock.remotePort == 53 || sock.remotePort == 123 || sock.remotePort == 853) {
                continue;
            }
            counts.merge(sock.remoteIp, 1, Integer::sum);
            total++;
        }
        String best = null;
        int bestCount = 0;
        for (Map.Entry<String, Integer> entry : counts.entrySet()) {
            if (entry.getValue() > bestCount) {
                best = entry.getKey();
                bestCount = entry.getValue();
            }
        }
        if (best == null || total > 4 && bestCount * 4 < total * 3) {
            return new Dom(null, 0, total);
        }
        return new Dom(best, bestCount, total);
    }

    private static boolean localOk(Facts facts, String local) {
        if (!Ip.isIpv4(local) || local.startsWith("127.")) {
            return false;
        }
        if (facts.physicalIps.isEmpty()) {
            return local.equals("0.0.0.0") || Ip.isPublic(local);
        }
        return facts.physicalIps.contains(local) || local.equals("0.0.0.0");
    }

    private record Detected(int pid, List<String> hosts) {
    }

    private record Dom(String ip, int count, int total) {
        double concentration() {
            return total == 0 ? 0 : (double) count / total;
        }
    }
}
