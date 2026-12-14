package chek.vpn;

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
            stopped = kill(vpn.pids());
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

    private boolean kill(java.util.List<Integer> pids) {
        boolean any = false;
        boolean windows = System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT).contains("win");
        String root = System.getenv("SystemRoot");
        String taskkill = (root == null ? "C:\\Windows" : root) + "\\System32\\taskkill.exe";
        for (int pid : pids) {
            if (pid <= 10) {
                continue;
            }
            boolean force = !signaled.add(pid);
            try {
                Commander.Result result = windows
                        ? Commander.run(Duration.ofSeconds(5), force
                        ? new String[]{taskkill, "/F", "/PID", Integer.toString(pid)}
                        : new String[]{taskkill, "/PID", Integer.toString(pid)})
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
}
