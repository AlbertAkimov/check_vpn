package chek.vpn;

import java.io.IOException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

public final class GuardMain {
    private static final String HELP = """
            Chek VPN — фоновый сторож личного VPN.

            Пока рабочий OpenVPN не подключён, программа молчит и ничего не отключает.
            Если OpenVPN подключён и поднимается другой VPN, сервер которого не в России,
            сторож предупреждает и отключает этот личный VPN.
            Личный VPN в Россию не трогает. Клиент может быть любым: Happ, WireGuard,
            встроенный VPN Windows или macOS и другие.

            Команды:
              Откройте «Chek VPN» двойным щелчком — окно не остаётся, программа в трее.
              В меню трея статус «Включено» или «Выключено», там же защита включается и выключается.

              java -jar dist/chek-vpn.jar              работать в фоне
              java -jar dist/chek-vpn.jar --once       проверить один раз и ничего не отключать
              java -jar dist/chek-vpn.jar --install    включить автозапуск при входе в систему
              java -jar dist/chek-vpn.jar --uninstall  выключить автозапуск
              java -jar dist/chek-vpn.jar --self-check прогнать встроенные проверки

            Настройка: ~/.chek-vpn/config.properties
              work.remotes=vpn.company.com
                  Если личный VPN тоже OpenVPN, укажите адрес только рабочего сервера.
                  Пока поле пустое, рабочим считается любой OpenVPN.
              allow.countries=RU
              ignore.names=Tailscale
                  Эти имена не трогать, даже если страна не Россия.

            Журнал: ~/.chek-vpn/guard.log
            Сейчас: ~/.chek-vpn/status.txt

            Первый запуск скачивает базу стран DB-IP (https://db-ip.com), около 5 МБ.
            На macOS отключение идёт через системную службу VPN текущего пользователя.
            На Windows встроенные VPN отключаются через rasdial, остальные — завершением
            их процесса. Если прав не хватит, сторож всё равно покажет предупреждение.
            """;

    public static void main(String[] args) {
        System.setProperty("apple.awt.UIElement", "true");
        System.setProperty("java.awt.headless", "false");
        int code;
        try {
            code = run(args);
        } catch (IllegalStateException e) {
            System.err.println(e.getMessage());
            code = 1;
        } catch (Exception e) {
            System.err.println(e.getMessage());
            code = 1;
        }
        System.exit(code);
    }

    static int run(String[] args) throws Exception {
        String arg = args.length == 0 ? "" : args[0];
        if (args.length > 1 || arg.equals("-h") || arg.equals("--help")) {
            if (args.length > 1 && !arg.equals("--help") && !arg.equals("-h")) {
                System.out.println("Неизвестная команда.");
            }
            System.out.println(HELP);
            return args.length > 1 ? 2 : 0;
        }
        if (arg.equals("--self-check")) {
            SelfCheck.run();
            System.out.println("Проверки прошли.");
            return 0;
        }
        if (!isWindows() && !isMac()) {
            System.err.println("Сторож работает на macOS и Windows.");
            return 2;
        }
        return switch (arg) {
            case "", "--once" -> guard(arg.equals("--once"));
            case "--install" -> install();
            case "--uninstall" -> uninstall();
            default -> {
                System.out.println(HELP);
                yield 2;
            }
        };
    }

    private static int guard(boolean once) throws Exception {
        Config config = Config.load();
        Log.init(config.dir);
        if (!once && !lock(config.dir)) {
            Log.info("Сторож уже запущен.");
            Notifier.notice("Chek VPN уже работает в трее.");
            return 0;
        }
        GuardSwitch guardSwitch = GuardSwitch.load(config.dir);
        guardSwitch.bind(Thread.currentThread());
        TrayUi tray = null;
        if (!once) {
            tray = new TrayUi(guardSwitch);
            tray.install();
            Notifier.notice("Chek VPN включён. Иконка у часов, в её меню написано, что программа видит.");
        }
        Log.info(once ? "Одна проверка, ничего не отключаю." : "Сторож запущен. Конфиг: " + config.dir.resolve("config.properties"));
        CountryDb countries = CountryDb.load(config.dir);
        long loaded = System.nanoTime();
        CachingDns dns = new CachingDns();
        SnapshotBuilder.TextFile files = GuardMain::readFile;
        Stopper stopper = new Stopper();
        Set<String> alerted = new HashSet<>();
        String previous = "";
        long lastError = 0;
        String watch = null;
        long lastFull = 0;
        List<Assessment> lastAssessments = List.of();
        while (!guardSwitch.quitRequested()) {
            long started = System.nanoTime();
            try {
                if (!once && !guardSwitch.enabled()) {
                    alerted.clear();
                    String paused = "guard=off\n";
                    if (!paused.equals(previous)) {
                        previous = paused;
                        Files.writeString(config.dir.resolve("status.txt"), paused, StandardCharsets.UTF_8);
                        Log.info("Защита выключена.");
                        if (tray != null) {
                            tray.setSituation("Защита выключена. Сеть не проверяю.");
                        }
                        Notifier.notice("Защита выключена. Сеть не проверяю.");
                    }
                    Thread.sleep(config.pollMs);
                    continue;
                }
                if (countries.isEmpty() && !once && System.nanoTime() - loaded > Duration.ofMinutes(10).toNanos()) {
                    countries = CountryDb.load(config.dir);
                    loaded = System.nanoTime();
                }
                long fullEvery = isWindows() ? Duration.ofSeconds(4).toNanos() : Duration.ofSeconds(15).toNanos();
                boolean full = once || watch == null || System.nanoTime() - lastFull >= fullEvery;
                if (!full) {
                    String current = isWindows() ? new WinCollector().watchKey() : new MacCollector().watchKey();
                    full = !current.equals(watch);
                    if (!full) {
                        retryBlocks(lastAssessments, stopper);
                        Thread.sleep(config.pollMs);
                        continue;
                    }
                    watch = current;
                }
                Facts facts = isWindows() ? new WinCollector().collect() : new MacCollector().collect();
                if (!once) {
                    watch = isWindows() ? new WinCollector().watchKey() : new MacCollector().watchKey();
                    lastFull = System.nanoTime();
                }
                Picture picture = SnapshotBuilder.build(facts, config, dns, files);
                List<Assessment> assessments = Policy.assess(picture, countries, config);
                lastAssessments = assessments;
                String status = status(picture, assessments);
                if (!status.equals(previous)) {
                    previous = status;
                    Files.writeString(config.dir.resolve("status.txt"), status, StandardCharsets.UTF_8);
                    Log.info(status.replace("\n", " | "));
                    String line = headline(picture, assessments);
                    if (tray != null) {
                        tray.setSituation(line);
                    }
                    boolean dialog = false;
                    for (Assessment assessment : assessments) {
                        if (assessment.verdict() == Verdict.BLOCK || assessment.verdict() == Verdict.WARN) {
                            dialog = true;
                            break;
                        }
                    }
                    if (!once && !dialog) {
                        Notifier.notice(line);
                    }
                }
                if (once) {
                    System.out.println();
                    System.out.println(report(picture, assessments));
                    return 0;
                }
                Set<String> alive = new HashSet<>();
                for (Assessment assessment : assessments) {
                    if (assessment.verdict() != Verdict.BLOCK && assessment.verdict() != Verdict.WARN) {
                        continue;
                    }
                    alive.add(assessment.key());
                    boolean fresh = alerted.add(assessment.key());
                    if (assessment.verdict() == Verdict.BLOCK) {
                        boolean stopped = stopper.stop(assessment.vpn());
                        if (fresh) {
                            String outcome = stopped
                                    ? " Я его отключил."
                                    : " Отключите его вручную — остановить автоматически не получилось.";
                            Notifier.alert(assessment.detail() + outcome);
                        }
                    } else if (fresh) {
                        Notifier.alert(assessment.detail());
                    }
                }
                alerted.retainAll(alive);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                Log.info("Сторож остановлен.");
                return 0;
            } catch (Exception e) {
                long now = System.nanoTime();
                if (now - lastError > Duration.ofSeconds(60).toNanos()) {
                    lastError = now;
                    Log.warn("Проверка не удалась: " + e.getMessage());
                }
                if (once) {
                    return 1;
                }
            }
            long spent = System.nanoTime() - started;
            long sleep = config.pollMs - TimeUnit.NANOSECONDS.toMillis(spent);
            if (sleep > 0) {
                try {
                    Thread.sleep(sleep);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    Log.info("Сторож остановлен.");
                    return 0;
                }
            }
        }
        Log.info("Сторож остановлен.");
        return 0;
    }

    private static void retryBlocks(List<Assessment> assessments, Stopper stopper) {
        for (Assessment assessment : assessments) {
            if (assessment.verdict() == Verdict.BLOCK) {
                stopper.stop(assessment.vpn());
            }
        }
    }

    private static String headline(Picture picture, List<Assessment> assessments) {
        if (picture.work().isEmpty()) {
            if (assessments.isEmpty()) {
                return "Рабочий OpenVPN не подключён. Личный VPN не вижу.";
            }
            return "Вижу «" + assessments.get(0).vpn().name()
                    + "». Рабочий OpenVPN не подключён, поэтому не отключаю.";
        }
        for (Assessment assessment : assessments) {
            if (assessment.verdict() == Verdict.BLOCK) {
                return "Рабочий OpenVPN подключён. Отключаю «" + assessment.vpn().name() + "».";
            }
        }
        for (Assessment assessment : assessments) {
            if (assessment.verdict() == Verdict.ALLOWED) {
                return "Вижу «" + assessment.vpn().name() + "», сервер в России. Не отключаю.";
            }
            if (assessment.verdict() == Verdict.WARN) {
                return "Вижу «" + assessment.vpn().name() + "», страну сервера не определил. Не отключаю.";
            }
            if (assessment.verdict() == Verdict.IGNORED) {
                return "Вижу «" + assessment.vpn().name() + "». Он в исключениях, не отключаю.";
            }
        }
        return "Рабочий OpenVPN подключён. Личный VPN не вижу.";
    }

    private static String status(Picture picture, List<Assessment> assessments) {
        StringBuilder text = new StringBuilder();
        text.append("work=").append(picture.work().isEmpty() ? "off" : "on").append('\n');
        for (WorkVpn work : picture.work()) {
            text.append("work-vpn ").append(work.name()).append(" pid=").append(work.pid());
            if (work.serverIp() != null) {
                text.append(" server=").append(work.serverIp());
            }
            text.append('\n');
        }
        for (Assessment assessment : assessments) {
            text.append(assessment.verdict().name().toLowerCase(Locale.ROOT))
                    .append(' ').append(assessment.vpn().name());
            if (assessment.vpn().serverIp() != null) {
                text.append(' ').append(assessment.vpn().serverIp());
            }
            if (assessment.country() != null) {
                text.append(' ').append(assessment.country());
            }
            text.append('\n');
        }
        return text.toString();
    }

    private static String report(Picture picture, List<Assessment> assessments) {
        StringBuilder text = new StringBuilder();
        if (picture.work().isEmpty()) {
            text.append("Рабочий OpenVPN: не подключён\n");
        } else {
            text.append("Рабочий OpenVPN: подключён\n");
            for (WorkVpn work : picture.work()) {
                text.append("  • ").append(work.name());
                if (work.pid() > 0) {
                    text.append(", pid ").append(work.pid());
                }
                if (work.serverIp() != null) {
                    text.append(", сервер ").append(work.serverIp());
                }
                text.append('\n');
            }
        }
        if (assessments.isEmpty()) {
            text.append("Других VPN нет.\n");
        } else {
            text.append("Личные VPN:\n");
            for (Assessment assessment : assessments) {
                text.append("  • ").append(assessment.vpn().name());
                if (assessment.vpn().serverIp() != null) {
                    text.append(" — ").append(assessment.vpn().serverIp());
                }
                if (assessment.country() != null) {
                    text.append(" — ").append(Names.phrase(assessment.country()));
                }
                text.append(" — ").append(switch (assessment.verdict()) {
                    case IDLE -> "не трогаю, рабочий VPN выключен";
                    case IGNORED -> "в исключениях, не трогаю";
                    case ALLOWED -> "страна разрешена, не трогаю";
                    case WARN -> "страна неизвестна, не трогаю";
                    case BLOCK -> "отключил бы";
                });
                text.append('\n');
            }
        }
        return text.toString();
    }

    private static int install() throws Exception {
        Config config = Config.load();
        if (isWindows()) {
            Path startup = Path.of(System.getenv("APPDATA"), "Microsoft", "Windows", "Start Menu", "Programs", "Startup", "ChekVpn.vbs");
            List<String> command = launchCommand(true, config.dir);
            String inner = String.join(" ", quoteWindows(command));
            String vbs = "Set sh = CreateObject(\"Wscript.Shell\")\r\n"
                    + "sh.Run \"" + inner.replace("\"", "\"\"") + "\", 0, False\r\n";
            Files.writeString(startup, vbs, StandardCharsets.UTF_8);
            System.out.println("Автозапуск включён: " + startup);
            System.out.println("Сторож стартует при следующем входе в Windows. Сейчас: java -jar dist\\chek-vpn.jar");
            return 0;
        }
        Path plist = Path.of(System.getProperty("user.home"), "Library", "LaunchAgents", "com.chek.vpn.plist");
        Files.createDirectories(plist.getParent());
        List<String> command = launchCommand(false, config.dir);
        StringBuilder args = new StringBuilder();
        for (String part : command) {
            args.append("    <string>").append(xml(part)).append("</string>\n");
        }
        String home = config.dir.toString();
        String body = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                + "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
                + "<plist version=\"1.0\">\n<dict>\n"
                + "  <key>Label</key>\n  <string>com.chek.vpn</string>\n"
                + "  <key>ProgramArguments</key>\n  <array>\n" + args
                + "  </array>\n"
                + "  <key>RunAtLoad</key>\n  <true/>\n"
                + "  <key>KeepAlive</key>\n  <dict>\n    <key>SuccessfulExit</key>\n    <false/>\n  </dict>\n"
                + "  <key>LimitLoadToSessionType</key>\n  <string>Aqua</string>\n"
                + "  <key>ThrottleInterval</key>\n  <integer>10</integer>\n"
                + "  <key>StandardOutPath</key>\n  <string>" + xml(home + "/stdout.log") + "</string>\n"
                + "  <key>StandardErrorPath</key>\n  <string>" + xml(home + "/stderr.log") + "</string>\n"
                + "</dict>\n</plist>\n";
        Files.writeString(plist, body, StandardCharsets.UTF_8);
        String uid = Commander.run(Duration.ofSeconds(3), "/usr/bin/id", "-u").out().trim();
        try {
            Commander.run(Duration.ofSeconds(5), "/bin/launchctl", "bootout", "gui/" + uid, plist.toString());
        } catch (Exception ignored) {
            // Службы ещё не было.
        }
        Commander.Result boot = Commander.run(Duration.ofSeconds(8), "/bin/launchctl", "bootstrap", "gui/" + uid, plist.toString());
        if (boot.code() != 0) {
            Commander.Result load = Commander.run(Duration.ofSeconds(8), "/bin/launchctl", "load", "-w", plist.toString());
            if (load.code() != 0) {
                System.err.println(boot.out());
                System.err.println(load.out());
                return 1;
            }
        }
        System.out.println("Автозапуск включён и сторож уже работает.");
        System.out.println("Состояние: " + config.dir.resolve("status.txt"));
        return 0;
    }

    private static int uninstall() throws Exception {
        if (isWindows()) {
            Path startup = Path.of(System.getenv("APPDATA"), "Microsoft", "Windows", "Start Menu", "Programs", "Startup", "ChekVpn.vbs");
            Files.deleteIfExists(startup);
            long self = ProcessHandle.current().pid();
            String script = "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*chek.vpn.GuardMain*' -or $_.CommandLine -like '*chek-vpn.jar*' } | Where-Object { $_.ProcessId -ne "
                    + self + " } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }";
            Commander.run(Duration.ofSeconds(15), WinCollector.powershell(), "-NoProfile", "-Command", script);
            System.out.println("Автозапуск выключен.");
            return 0;
        }
        Path plist = Path.of(System.getProperty("user.home"), "Library", "LaunchAgents", "com.chek.vpn.plist");
        String uid = Commander.run(Duration.ofSeconds(3), "/usr/bin/id", "-u").out().trim();
        try {
            Commander.run(Duration.ofSeconds(5), "/bin/launchctl", "bootout", "gui/" + uid, plist.toString());
        } catch (Exception ignored) {
            try {
                Commander.run(Duration.ofSeconds(5), "/bin/launchctl", "unload", plist.toString());
            } catch (Exception ignoredAgain) {
                // Уже выключен.
            }
        }
        Files.deleteIfExists(plist);
        System.out.println("Автозапуск выключен.");
        return 0;
    }

    private static List<String> quoteWindows(List<String> command) {
        List<String> quoted = new ArrayList<>();
        for (String part : command) {
            quoted.add(part.contains(" ") ? "\"" + part + "\"" : part);
        }
        return quoted;
    }

    private static List<String> launchCommand(boolean windowless, Path installDir) throws IOException {
        List<String> command = new ArrayList<>();
        String binary = windowless && isWindows() ? "javaw.exe" : (isWindows() ? "java.exe" : "java");
        command.add(Path.of(System.getProperty("java.home"), "bin", binary).toString());
        if (!isWindows()) {
            command.add("-Dapple.awt.UIElement=true");
        }
        command.add("-Djava.awt.headless=false");
        command.add("-Xms32m");
        command.add("-Xmx128m");
        command.add("-XX:+UseSerialGC");
        command.add("-XX:TieredStopAtLevel=1");
        Path location = codeLocation();
        if (location != null && location.getFileName().toString().endsWith(".jar")) {
            Path stable = installDir.resolve("chek-vpn.jar");
            Files.copy(location, stable, StandardCopyOption.REPLACE_EXISTING);
            command.add("-jar");
            command.add(stable.toAbsolutePath().toString());
        } else if (location != null && Files.isDirectory(location)) {
            command.add("-cp");
            command.add(location.toAbsolutePath().toString());
            command.add("chek.vpn.GuardMain");
        } else {
            throw new IOException("Не вижу, откуда запущена программа. Сначала соберите её скриптом scripts/build.sh");
        }
        return command;
    }

    private static Path codeLocation() {
        try {
            return Path.of(GuardMain.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        } catch (Exception e) {
            return null;
        }
    }

    private static FileChannel lockChannel;
    private static FileLock fileLock;

    private static boolean lock(Path dir) throws IOException {
        lockChannel = FileChannel.open(dir.resolve("guard.lock"),
                StandardOpenOption.CREATE, StandardOpenOption.WRITE);
        fileLock = lockChannel.tryLock();
        if (fileLock == null) {
            lockChannel.close();
            return false;
        }
        return true;
    }

    private static String readFile(String path) {
        try {
            return Files.readString(Path.of(path));
        } catch (Exception e) {
            return null;
        }
    }

    private static String xml(String value) {
        return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }

    private static boolean isWindows() {
        return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
    }

    private static boolean isMac() {
        return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("mac");
    }

    private static final class CachingDns implements SnapshotBuilder.Resolver {
        private final ExecutorService executor = Executors.newCachedThreadPool(r -> {
            Thread thread = new Thread(r, "chek-dns");
            thread.setDaemon(true);
            return thread;
        });
        private final Map<String, List<String>> cache = new HashMap<>();
        private final Map<String, Long> cachedAt = new HashMap<>();

        @Override
        public List<String> resolve(String host) {
            long now = System.nanoTime();
            Long previous = cachedAt.get(host);
            if (previous != null && now - previous < Duration.ofMinutes(10).toNanos()) {
                return cache.getOrDefault(host, List.of());
            }
            List<String> found = List.of();
            try {
                found = executor.submit(() -> {
                    List<String> ips = new ArrayList<>();
                    for (InetAddress address : InetAddress.getAllByName(host)) {
                        if (address instanceof Inet4Address && Ip.isPublic(address.getHostAddress())) {
                            ips.add(address.getHostAddress());
                        }
                    }
                    return ips;
                }).get(2, TimeUnit.SECONDS);
            } catch (Exception e) {
                found = List.of();
            }
            cache.put(host, found);
            cachedAt.put(host, now);
            return found;
        }
    }
}
