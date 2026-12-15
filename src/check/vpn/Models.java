package check.vpn;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/** Сырые наблюдения с машины. Сборщики только наполняют, решение принимается отдельно. */
final class Facts {
    final List<Proc> procs = new ArrayList<>();
    final List<Sock> socks = new ArrayList<>();
    final List<Service> services = new ArrayList<>();
    final Set<String> physicalIps = new LinkedHashSet<>();
    final List<String> tunnelDefaultIfaces = new ArrayList<>();
    /** Подключённый адаптер OpenVPN, через который уже есть маршрут по умолчанию. */
    final List<String> workTunnelIfaces = new ArrayList<>();

    static final class Proc {
        final int pid;
        final int ppid;
        final String exe;
        final String command;

        Proc(int pid, int ppid, String exe, String command) {
            this.pid = pid;
            this.ppid = ppid;
            this.exe = exe == null ? "" : exe;
            this.command = command == null ? "" : command;
        }

        String haystack() {
            return (exe + " " + command).toLowerCase(java.util.Locale.ROOT);
        }
    }

    static final class Sock {
        final int pid;
        final String localIp;
        final String remoteIp;
        final int remotePort;

        Sock(int pid, String localIp, String remoteIp, int remotePort) {
            this.pid = pid;
            this.localIp = localIp;
            this.remoteIp = remoteIp;
            this.remotePort = remotePort;
        }
    }

    static final class Service {
        String name = "";
        String bundle = "";
        String state = "";
        String iface = "";
        String remote = "";
        int sessionPid = -1;
    }
}

record WorkVpn(int pid, String name, String serverIp) {
}

record PersonalVpn(
        String name,
        String serverIp,
        String stopKind,
        String stopTarget,
        List<Integer> pids
) {
}

record Picture(List<WorkVpn> work, List<PersonalVpn> personal) {
}
