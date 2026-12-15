package check.vpn;

import java.util.List;
import java.util.Objects;

final class SelfCheck {
    private static int passed;

    private SelfCheck() {
    }

    static void run() throws Exception {
        passed = 0;
        ip();
        countries();
        namesAndOpenVpn();
        macHappWithoutWork();
        macHappWithWork();
        twoOpenVpn();
        openVpnServiceIsWork();
        windowsHapp();
        windowsHappOneConnection();
        windowsHappWithoutTunnel();
        windowsOpenVpnByAdapter();
        windowsXrayWithoutSocket();
        eitherOrder();
        if (passed < 20) {
            throw new IllegalStateException("Слишком мало проверок: " + passed);
        }
    }

    private static void ip() {
        eq(Ip.isPublic("185.206.170.110"), true, "public");
        eq(Ip.isPublic("8.8.8.8"), true, "dns");
        eq(Ip.isPublic("10.8.0.1"), false, "private10");
        eq(Ip.isPublic("192.168.1.1"), false, "lan");
        eq(Ip.isPublic("172.16.0.1"), false, "private172");
        eq(Ip.isPublic("100.64.0.1"), false, "cgnat");
        eq(Ip.isPublic("198.18.0.1"), false, "fake");
        eq(Ip.isPublic("254.1.1.1"), false, "reserved");
        eq(Ip.isPublic("127.0.0.1"), false, "loop");
        eq(SnapshotBuilder.active("Connected"), true, "connected");
        eq(SnapshotBuilder.active("Connecting"), true, "connecting");
        eq(SnapshotBuilder.active("Disconnected"), false, "disconnected");
        eq(SnapshotBuilder.active("Disconnecting"), false, "disconnecting");
        String calm = MacCollector.fingerprint("""
                * (Connected)      ID VPN (su.ffg.happ)  "Happ"  [VPN:su.ffg.happ]
                """, """
                default            link#18            UCSg                utun4
                default            192.168.1.1        UGScIg              en0
                """, "");
        String again = MacCollector.fingerprint("""
                * (Connected)      ID VPN (su.ffg.happ)  "Happ"  [VPN:su.ffg.happ]
                """, """
                default            link#18            UCSg                utun4
                default            192.168.1.1        UGScIg              en0
                """, "");
        eq(calm, again, "watch stable");
        String connected = MacCollector.fingerprint("""
                * (Connecting)     ID VPN (su.ffg.happ)  "Happ"  [VPN:su.ffg.happ]
                """, """
                default            192.168.1.1        UGScIg              en0
                """, "999");
        eq(calm.equals(connected), false, "watch sees new vpn");
    }

    private static void countries() throws Exception {
        CountryDb db = CountryDb.fromCsv("""
                0.0.0.0,0.255.255.255,ZZ
                5.6.7.0,5.6.7.255,RU
                185.206.170.0,185.206.170.255,NL
                185.206.171.0,185.206.171.255,DE
                """);
        eq(db.country("185.206.170.0"), "NL", "start");
        eq(db.country("185.206.170.255"), "NL", "end");
        eq(db.country("185.206.171.10"), "DE", "next");
        eq(db.country("5.6.7.8"), "RU", "ru");
        eq(db.country("0.1.2.3"), null, "zz");
        eq(db.country("9.9.9.9"), null, "gap");
        eq(db.country("198.18.0.1"), null, "not public");
    }

    private static void namesAndOpenVpn() {
        eq(SnapshotBuilder.executableFileName("\"C:\\Program Files\\OpenVPN\\bin\\openvpn.exe\" --config \"C:\\a b.ovpn\""),
                "openvpn.exe", "quoted exe");
        eq(SnapshotBuilder.executableFileName("/usr/local/sbin/openvpn --config x"), "openvpn", "mac exe");
        Facts.Proc gui = new Facts.Proc(1, 0, "C:\\Program Files\\OpenVPN\\bin\\openvpn-gui.exe",
                "\"C:\\Program Files\\OpenVPN\\bin\\openvpn-gui.exe\"");
        eq(SnapshotBuilder.isOpenVpnDaemon(gui), false, "gui is not daemon");
        Facts.Proc daemon = new Facts.Proc(2, 0, "", "/usr/local/sbin/openvpn --config /tmp/w.ovpn");
        eq(SnapshotBuilder.isOpenVpnDaemon(daemon), true, "daemon");
        eq(SnapshotBuilder.configPaths("--config \"/Users/bert/My VPNs/work.ovpn\" --remote a.example"),
                List.of("/Users/bert/My VPNs/work.ovpn"), "config path");
        eq(SnapshotBuilder.remotesFromConfig("""
                remote-cert-tls server
                # remote evil.example
                remote work.example.net 1194
                remote "de.example.org" 443
                """), List.of("work.example.net", "de.example.org"), "config remotes");
    }

    private static void macHappWithoutWork() {
        Picture picture = SnapshotBuilder.build(macFacts(false), Config.test(List.of(), "RU", ""),
                SnapshotBuilder.NO_DNS, SnapshotBuilder.NO_FILES);
        eq(picture.work().size(), 0, "no work");
        eq(picture.personal().size(), 1, "one personal");
        eq(picture.personal().get(0).name(), "Happ", "happ name");
        eq(picture.personal().get(0).serverIp(), "185.206.170.110", "happ server");
        eq(picture.personal().get(0).stopKind(), "scutil", "stop via scutil");
        eq(picture.personal().get(0).pids(), List.of(12265), "kill only tunnel");
        List<Assessment> idle = Policy.assess(picture, ip -> "NL", Config.test(List.of(), "RU", ""));
        eq(idle.get(0).verdict(), Verdict.IDLE, "idle without work");
    }

    private static void macHappWithWork() {
        Picture picture = SnapshotBuilder.build(macFacts(true), Config.test(List.of(), "RU", ""),
                SnapshotBuilder.NO_DNS, SnapshotBuilder.NO_FILES);
        eq(picture.work().isEmpty(), false, "work on");
        List<Assessment> blocked = Policy.assess(picture, ip -> "185.206.170.110".equals(ip) ? "NL" : "DE",
                Config.test(List.of(), "RU", ""));
        eq(verdict(blocked, "Happ"), Verdict.BLOCK, "block nl");
        List<Assessment> allowed = Policy.assess(picture, ip -> "RU", Config.test(List.of(), "RU", ""));
        eq(verdict(allowed, "Happ"), Verdict.ALLOWED, "allow ru");
        List<Assessment> ignored = Policy.assess(picture, ip -> "NL", Config.test(List.of(), "RU", "happ"));
        eq(verdict(ignored, "Happ"), Verdict.IGNORED, "ignore name");
        List<Assessment> unknown = Policy.assess(picture, ip -> null, Config.test(List.of(), "RU", ""));
        eq(verdict(unknown, "Happ"), Verdict.BLOCK, "unknown country still off");
    }

    private static void twoOpenVpn() {
        Facts facts = new Facts();
        facts.physicalIps.add("192.168.1.10");
        facts.procs.add(new Facts.Proc(10, 1, "",
                "/usr/local/sbin/openvpn --config /tmp/work.ovpn"));
        facts.procs.add(new Facts.Proc(11, 1, "",
                "/usr/local/sbin/openvpn --remote de.example.org"));
        facts.socks.add(new Facts.Sock(11, "192.168.1.10", "185.206.170.110", 1194));
        SnapshotBuilder.TextFile files = path -> path.equals("/tmp/work.ovpn") ? """
                remote-cert-tls server
                # remote evil.example
                remote work.example.net 1194
                """ : null;
        SnapshotBuilder.Resolver dns = host -> switch (host) {
            case "work.example.net" -> List.of("5.6.7.8");
            case "de.example.org" -> List.of("185.206.170.110");
            default -> List.of();
        };
        Picture picture = SnapshotBuilder.build(facts, Config.test(List.of("work.example.net"), "RU", ""), dns, files);
        eq(picture.work().size(), 1, "one work ovpn");
        eq(picture.work().get(0).pid(), 10, "older is work");
        eq(picture.personal().size(), 1, "personal ovpn");
        eq(picture.personal().get(0).serverIp(), "185.206.170.110", "personal server");
        eq(picture.personal().get(0).stopKind(), "kill", "kill personal ovpn");
        eq(Policy.assess(picture, ip -> "NL", Config.test(List.of("work.example.net"), "RU", "")).get(0).verdict(),
                Verdict.BLOCK, "block personal ovpn");
    }

    private static void openVpnServiceIsWork() {
        Facts facts = new Facts();
        Facts.Service service = new Facts.Service();
        service.name = "Office";
        service.bundle = "VPN:net.openvpn.client";
        service.state = "Connected";
        service.remote = "5.6.7.8";
        facts.services.add(service);
        Picture picture = SnapshotBuilder.build(facts, Config.test(List.of(), "RU", ""),
                SnapshotBuilder.NO_DNS, SnapshotBuilder.NO_FILES);
        eq(picture.work().size(), 1, "connect service is work");
        eq(picture.personal().size(), 0, "not personal");
    }

    private static void windowsHapp() {
        Facts facts = WinCollector.parse("""
                PROC\t100\t1\tC:\\Program Files\\OpenVPN\\bin\\openvpn.exe\t"C:\\Program Files\\OpenVPN\\bin\\openvpn.exe" --remote 5.6.7.8 1194
                PROC\t200\t1\tC:\\Program Files\\Happ\\Happ.exe\t"C:\\Program Files\\Happ\\Happ.exe"
                SOCK\t200\t192.168.1.5\t185.206.170.110\t443
                SOCK\t200\t192.168.1.5\t185.206.170.110\t443
                SOCK\t200\t192.168.1.5\t185.206.170.110\t443
                SOCK\t200\t192.168.1.5\t185.206.170.110\t443
                SOCK\t200\t192.168.1.5\t185.206.170.110\t443
                SOCK\t200\t192.168.1.5\t185.206.170.110\t443
                ADDR\tEthernet\t192.168.1.5
                ADAPTER\tEthernet\tIntel Ethernet\tup
                ADAPTER\tHapp\tWintun Userspace Tunnel\tup
                ROUTE\tEthernet
                ROUTE\tHapp
                RAS\tOffice\tConnected\t5.6.7.8
                """);
        eq(facts.physicalIps.contains("192.168.1.5"), true, "lan ip");
        eq(facts.tunnelDefaultIfaces, List.of("Happ"), "happ tunnel");
        Picture picture = SnapshotBuilder.build(facts, Config.test(List.of(), "RU", ""),
                SnapshotBuilder.NO_DNS, SnapshotBuilder.NO_FILES);
        eq(picture.work().isEmpty(), false, "windows work");
        List<Assessment> list = Policy.assess(picture, ip -> "185.206.170.110".equals(ip) ? "NL" : "RU",
                Config.test(List.of(), "RU", ""));
        eq(verdict(list, "Happ"), Verdict.BLOCK, "windows block");
        eq(verdict(list, "Office"), null, "same server as work is hidden");
        eq(WinCollector.vpnAdapter("Ethernet", "WAN Miniport (PPTP)"), false, "miniport");
        eq(WinCollector.vpnAdapter("Happ", "Wintun Userspace Tunnel"), true, "wintun");
        eq(WinCollector.workAdapter("OpenVPN Connect DCO", "OpenVPN Data Channel Offload"), true, "ovpn adapter");
        eq(WinCollector.workAdapter("Ethernet", "WAN Miniport (PPTP)"), false, "wan is not work");
    }

    private static void windowsHappOneConnection() {
        Facts facts = WinCollector.parse("""
                PROC\t100\t1\tC:\\Program Files\\OpenVPN\\bin\\openvpn.exe\t"C:\\Program Files\\OpenVPN\\bin\\openvpn.exe"
                PROC\t200\t1\tC:\\Program Files\\FlyFrogLLC\\Happ\\core\\xray.exe\tC:\\Program Files\\FlyFrogLLC\\Happ\\core\\xray.exe
                SOCK\t200\t192.168.1.5\t185.206.170.110\t443
                ADDR\tEthernet\t192.168.1.5
                ADAPTER\tEthernet\tIntel Ethernet\tup
                ADAPTER\tHapp\tWintun Userspace Tunnel\tup
                ROUTE\tHapp
                """);
        List<Assessment> list = assessWindows(facts);
        eq(verdict(list, "Happ"), Verdict.BLOCK, "one happ socket");
    }

    private static void windowsHappWithoutTunnel() {
        Facts facts = WinCollector.parse("""
                PROC\t100\t1\tC:\\Program Files\\OpenVPN\\bin\\openvpn.exe\t"C:\\Program Files\\OpenVPN\\bin\\openvpn.exe"
                PROC\t200\t1\tC:\\Program Files\\FlyFrogLLC\\Happ\\core\\xray.exe\tC:\\Program Files\\FlyFrogLLC\\Happ\\core\\xray.exe
                SOCK\t200\t192.168.1.5\t185.206.170.110\t443
                ADDR\tEthernet\t192.168.1.5
                ADAPTER\tEthernet\tIntel Ethernet\tup
                """);
        List<Assessment> list = assessWindows(facts);
        eq(verdict(list, "Happ"), Verdict.BLOCK, "happ proxy mode");
    }

    private static void windowsOpenVpnByAdapter() {
        Facts facts = WinCollector.parse("""
                PROC\t200\t1\tC:\\Program Files\\FlyFrogLLC\\Happ\\core\\xray.exe\tC:\\Program Files\\FlyFrogLLC\\Happ\\core\\xray.exe
                SOCK\t200\t192.168.1.5\t185.206.170.110\t443
                ADDR\tEthernet\t192.168.1.5
                ADAPTER\tEthernet\tIntel Ethernet\tup
                ADAPTER\tOpenVPN\tOpenVPN Data Channel Offload\tup
                ROUTE\tOpenVPN
                """);
        eq(facts.workTunnelIfaces, List.of("OpenVPN"), "work route");
        Picture picture = SnapshotBuilder.build(facts, Config.test(List.of(), "RU", ""),
                SnapshotBuilder.NO_DNS, SnapshotBuilder.NO_FILES);
        eq(picture.work().isEmpty(), false, "adapter is work");
        List<Assessment> list = Policy.assess(picture, ip -> "NL", Config.test(List.of(), "RU", ""));
        eq(verdict(list, "Happ"), Verdict.BLOCK, "block when only adapter");
    }

    private static void windowsXrayWithoutSocket() {
        Facts facts = WinCollector.parse("""
                PROC\t100\t1\tC:\\Program Files\\OpenVPN\\bin\\openvpn.exe\tC:\\Program Files\\OpenVPN\\bin\\openvpn.exe
                PROC\t200\t1\tC:\\Program Files\\FlyFrogLLC\\Happ\\core\\xray.exe\tC:\\Program Files\\FlyFrogLLC\\Happ\\core\\xray.exe
                ADDR\tEthernet\t192.168.1.5
                ADAPTER\tEthernet\tIntel Ethernet\tup
                """);
        List<Assessment> list = assessWindows(facts);
        eq(verdict(list, "Happ"), Verdict.BLOCK, "xray without socket still off");
        String merged = WinCollector.merge("\"openvpn-gui.exe\",\"9\",\"Console\",\"1\",\"1 K\"\n\"xray.exe\",\"200\",\"Console\",\"1\",\"1 K\"",
                "  TCP    192.168.1.5:111    185.206.170.110:443    УСТАНОВЛЕНО    200\n", "");
        Facts fromNetstat = WinCollector.parse(merged);
        eq(fromNetstat.procs.size(), 1, "gui is not a core");
        eq(fromNetstat.procs.get(0).exe, "xray.exe", "xray from tasklist");
        eq(fromNetstat.socks.size(), 1, "russian netstat");
        Facts tunLocal = WinCollector.parse("""
                PROC\t100\t1\tC:\\Program Files\\OpenVPN\\bin\\openvpn.exe\tC:\\Program Files\\OpenVPN\\bin\\openvpn.exe
                PROC\t200\t1\tC:\\Program Files\\FlyFrogLLC\\Happ\\core\\xray.exe\tC:\\Program Files\\FlyFrogLLC\\Happ\\core\\xray.exe
                SOCK\t200\t10.8.0.2\t185.206.170.110\t443
                ADDR\tEthernet\t192.168.1.5
                ADAPTER\tEthernet\tIntel Ethernet\tup
                """);
        eq(verdict(assessWindows(tunLocal), "Happ"), Verdict.BLOCK, "server ip from tun socket");
        String junk = WinCollector.merge("", "", "", "\uFFFD\uFFFD\u796D\n");
        eq(WinCollector.parse(junk).services.isEmpty(), true, "drop broken ras name");
    }

    private static void eitherOrder() {
        String happ = """
                PROC\t200\t1\tC:\\Program Files\\FlyFrogLLC\\Happ\\core\\xray.exe\tC:\\Program Files\\FlyFrogLLC\\Happ\\core\\xray.exe
                SOCK\t200\t192.168.1.5\t185.206.170.110\t443
                ADDR\tEthernet\t192.168.1.5
                ADAPTER\tEthernet\tIntel Ethernet\tup
                """;
        String both = """
                PROC\t100\t1\tC:\\Program Files\\OpenVPN\\bin\\openvpn.exe\tC:\\Program Files\\OpenVPN\\bin\\openvpn.exe
                """ + happ;
        eq(verdict(assessWindows(WinCollector.parse(happ)), "Happ"), Verdict.IDLE, "personal first waits");
        eq(verdict(assessWindows(WinCollector.parse(both)), "Happ"), Verdict.BLOCK, "work second still blocks");
    }

    private static List<Assessment> assessWindows(Facts facts) {
        Picture picture = SnapshotBuilder.build(facts, Config.test(List.of(), "RU", ""),
                SnapshotBuilder.NO_DNS, SnapshotBuilder.NO_FILES);
        return Policy.assess(picture, ip -> "185.206.170.110".equals(ip) ? "NL" : "RU",
                Config.test(List.of(), "RU", ""));
    }

    private static Facts macFacts(boolean withOpenVpn) {
        Facts facts = new Facts();
        MacCollector.parseIfconfig("""
                en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
                	inet 192.168.1.102 netmask 0xffffff00 broadcast 192.168.1.255
                utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1500
                	inet 198.18.0.1 --> 198.18.0.1 netmask 0xffff0000
                """, facts);
        MacCollector.parseRoutes("""
                default            link#18            UCSg                utun4
                default            192.168.1.1        UGScIg              en0
                """, facts);
        String ps = """
                  450     1 /Applications/Happ.app/Contents/MacOS/Happ
                12265     1 /Applications/Happ.app/Contents/PlugIns/Tunnel.appex/Contents/MacOS/Tunnel
                """;
        if (withOpenVpn) {
            ps += "  999     1 /usr/local/sbin/openvpn --config /Users/bert/work.ovpn --remote 5.6.7.8\n";
        }
        MacCollector.parsePs(ps, facts);
        MacCollector.parseLsof("""
                Tunnel    12265 bert   16u  IPv4 0x1      0t0  TCP 192.168.1.102:52973->185.206.170.110:443 (ESTABLISHED)
                Tunnel    12265 bert   17u  IPv4 0x1      0t0  TCP 192.168.1.102:52974->185.206.170.110:443 (ESTABLISHED)
                Tunnel    12265 bert   18u  IPv4 0x1      0t0  TCP 192.168.1.102:52975->8.8.8.8:443 (ESTABLISHED)
                Tunnel    12265 bert   19u  IPv4 0x1      0t0  TCP 198.18.0.1:52976->1.1.1.1:443 (ESTABLISHED)
                """, facts);
        for (Facts.Service service : MacCollector.parseServiceList("""
                Available network connection services in the current set (*=enabled):
                * (Connected)      45403658-642F-4176-8DA8-625319349AE1 VPN (su.ffg.happ)  "Happ"                           [VPN:su.ffg.happ]
                * (Connected)      AAAA VPN (com.apple.private.relay)  "iCloud"                           [VPN:com.apple.networkextension.relay]
                * (Disconnected)   BBBB VPN (com.foo.bar)  "Old"                           [VPN:com.foo.bar]
                """)) {
            if ("Happ".equals(service.name)) {
                MacCollector.applyStatus(service, """
                        Connected
                          InterfaceName : utun4
                          SessionPID : 450
                          RemoteAddress : 254.1.1.1
                          ServerAddress : 254.1.1.1
                        """);
            }
            facts.services.add(service);
        }
        return facts;
    }

    private static Verdict verdict(List<Assessment> list, String name) {
        for (Assessment assessment : list) {
            if (assessment.vpn().name().equalsIgnoreCase(name)) {
                return assessment.verdict();
            }
        }
        return null;
    }

    private static void eq(Object actual, Object expected, String label) {
        if (!Objects.equals(actual, expected)) {
            throw new IllegalStateException(label + ": ожидалось [" + expected + "], получилось [" + actual + "]");
        }
        passed++;
    }
}
