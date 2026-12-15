package check.vpn;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;

final class Log {
    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
    private static Path file;

    private Log() {
    }

    static void init(Path dir) {
        file = dir.resolve("guard.log");
    }

    static synchronized void info(String message) {
        write("INFO", message);
    }

    static synchronized void warn(String message) {
        write("WARN", message);
    }

    private static void write(String level, String message) {
        String line = LocalDateTime.now().format(TIME) + " " + level + " " + message;
        System.out.println(line);
        if (file == null) {
            return;
        }
        try {
            if (Files.isRegularFile(file) && Files.size(file) > 2_000_000) {
                Files.move(file, file.resolveSibling("guard.log.1"), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            }
            Files.writeString(file, line + System.lineSeparator(), java.nio.charset.StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        } catch (IOException ignored) {
            // Журнал не должен останавливать защиту.
        }
    }
}
