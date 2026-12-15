package check.vpn;

import java.time.Duration;
import java.util.HashSet;
import java.util.Set;

final class Stopper {
    private final Set<Integer> signaled = new HashSet<>();

    boolean stop(PersonalVpn vpn) {
        boolean stopped = false;
        try {
            if ("scutil".equals(vpn.stopKind())) {
                Commander.Result result = Commander.run(Duration.ofSeconds(5),
                        "/usr/sbin/scutil", "--nc", "stop", vpn.stopTarget());
                stopped = result.code() == 0;
                Log.info("Останавливаю «" + vpn.stopTarget() + "» через macOS: код " + result.code());
            } else if ("ras".equals(vpn.stopKind())) {
                stopped = rasDisconnect(vpn.stopTarget());
            }
        } catch (Exception e) {
            Log.warn("Не удалось отключить «" + vpn.name() + "»: " + e.getMessage());
        }
        if (!stopped) {
            stopped = kill(vpn);
        }
        return stopped;
    }

    private boolean rasDisconnect(String name) throws Exception {
        String root = System.getenv("SystemRoot");
        String rasdial = (root == null ? "C:\\Windows" : root) + "\\System32\\rasdial.exe";
        Commander.Result result = Commander.run(Duration.ofSeconds(8), rasdial, name, "/disconnect");
        Log.info("Отключаю «" + name + "» через rasdial: код " + result.code());
        return result.code() == 0;
    }

    private boolean kill(PersonalVpn vpn) {
        boolean any = false;
        boolean windows = System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT).contains("win");
        String root = System.getenv("SystemRoot");
        if (root == null || root.isBlank()) {
            root = "C:\\Windows";
        }
        String taskkill = root + "\\System32\\taskkill.exe";
        if (windows && happFamily(vpn.name())) {
            for (String image : new String[]{
                    "xray.exe", "sing-box.exe", "Happ.exe", "tun2proxy-bin.exe", "udpgw-server.exe", "hysteria.exe"
            }) {
                any = task(taskkill, "/F", "/T", "/IM", image) || any;
            }
            any = task(root + "\\System32\\sc.exe", "stop", "HappService") || any;
        }
        for (int pid : vpn.pids()) {
            if (pid <= 10) {
                continue;
            }
            boolean force = windows || !signaled.add(pid);
            try {
                Commander.Result result = windows
                        ? Commander.run(Duration.ofSeconds(5), taskkill, "/F", "/T", "/PID", Integer.toString(pid))
                        : Commander.run(Duration.ofSeconds(5), "/bin/kill", force ? "-KILL" : "-TERM", Integer.toString(pid));
                if (result.code() == 0) {
                    any = true;
                }
                Log.info("Завершаю процесс " + pid + ": код " + result.code());
            } catch (Exception e) {
                Log.warn("Не завершил процесс " + pid + ": " + e.getMessage());
            }
        }
        return any;
    }

    private static boolean happFamily(String name) {
        String lower = name == null ? "" : name.toLowerCase(java.util.Locale.ROOT);
        return lower.equals("happ") || lower.equals("xray") || lower.equals("sing-box");
    }

    private static boolean task(String... cmd) {
        try {
            Commander.Result result = Commander.run(Duration.ofSeconds(5), cmd);
            Log.info("Команда " + cmd[cmd.length - 1] + ": код " + result.code());
            return result.code() == 0;
        } catch (Exception e) {
            Log.warn("Не выполнил остановку: " + e.getMessage());
            return false;
        }
    }
}
