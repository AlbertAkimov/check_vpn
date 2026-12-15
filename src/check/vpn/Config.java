package check.vpn;

import java.io.IOException;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Properties;
import java.util.Set;

final class Config {
    final Path dir;
    final List<String> workRemotes;
    final Set<String> allowCountries;
    final Set<String> ignoreNames;
    final long pollMs;

    Config(Path dir, List<String> workRemotes, Set<String> allowCountries, Set<String> ignoreNames, long pollMs) {
        this.dir = dir;
        this.workRemotes = workRemotes;
        this.allowCountries = allowCountries;
        this.ignoreNames = ignoreNames;
        this.pollMs = pollMs;
    }

    static Config test(List<String> workRemotes, String allow, String ignore) {
        return new Config(Path.of("."), workRemotes, countries(allow), names(ignore), 1000);
    }

    static Config load() throws IOException {
        Path dir = Path.of(System.getProperty("user.home"), ".check-vpn");
        Path legacy = Path.of(System.getProperty("user.home"), ".chek-vpn");
        if (!Files.isDirectory(dir) && Files.isDirectory(legacy)) {
            dir = legacy;
        }
        Files.createDirectories(dir);
        Path file = dir.resolve("config.properties");
        if (!Files.exists(file)) {
            Files.writeString(file, """
                    # Хосты или IP рабочего OpenVPN через запятую.
                    # Пусто = любой OpenVPN считается рабочим.
                    # Если личный VPN тоже OpenVPN, укажите здесь только рабочий сервер.
                    work.remotes=

                    # Страны, которые можно держать вместе с рабочим VPN.
                    allow.countries=RU

                    # Как часто смотреть сеть, миллисекунды.
                    poll.ms=1000

                    # Имена личных VPN, которые не трогать, даже если страна не Россия.
                    ignore.names=
                    """, StandardCharsets.UTF_8);
        }
        Properties properties = new Properties();
        try (Reader reader = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
            properties.load(reader);
        }
        long poll = 1000;
        try {
            poll = Long.parseLong(properties.getProperty("poll.ms", "1000").trim());
        } catch (NumberFormatException ignored) {
            poll = 1000;
        }
        poll = Math.max(300, Math.min(poll, 10_000));
        String allow = properties.getProperty("allow.countries", "RU");
        if (allow == null || allow.isBlank()) {
            allow = "RU";
        }
        return new Config(
                dir,
                split(properties.getProperty("work.remotes", "")),
                countries(allow),
                names(properties.getProperty("ignore.names", "")),
                poll);
    }

    static boolean ignored(Config config, String name) {
        String lower = name.toLowerCase(Locale.ROOT);
        for (String ignore : config.ignoreNames) {
            if (!ignore.isEmpty() && lower.contains(ignore)) {
                return true;
            }
        }
        return false;
    }

    private static List<String> split(String raw) {
        List<String> values = new ArrayList<>();
        if (raw == null) {
            return values;
        }
        for (String part : raw.split(",")) {
            String trimmed = part.trim();
            if (!trimmed.isEmpty()) {
                values.add(trimmed);
            }
        }
        return values;
    }

    private static Set<String> countries(String raw) {
        Set<String> values = new LinkedHashSet<>();
        for (String part : split(raw)) {
            values.add(part.toUpperCase(Locale.ROOT));
        }
        if (values.isEmpty()) {
            values.add("RU");
        }
        return values;
    }

    private static Set<String> names(String raw) {
        Set<String> values = new LinkedHashSet<>();
        for (String part : split(raw)) {
            values.add(part.toLowerCase(Locale.ROOT));
        }
        return values;
    }
}
