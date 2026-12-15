package check.vpn;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/** Включена ли защита. Состояние сохраняется между запусками. */
final class GuardSwitch {
    private final Path file;
    private volatile boolean enabled = true;
    private volatile boolean quit;
    private volatile Thread loop;

    private GuardSwitch(Path file) {
        this.file = file;
    }

    static GuardSwitch load(Path dir) {
        GuardSwitch guard = new GuardSwitch(dir.resolve("enabled"));
        try {
            if (Files.isRegularFile(guard.file)) {
                guard.enabled = !"false".equalsIgnoreCase(Files.readString(guard.file).trim());
            }
        } catch (Exception ignored) {
            guard.enabled = true;
        }
        return guard;
    }

    void bind(Thread loop) {
        this.loop = loop;
    }

    boolean enabled() {
        return enabled;
    }

    void setEnabled(boolean value) {
        enabled = value;
        try {
            Files.writeString(file, value ? "true\n" : "false\n", StandardCharsets.UTF_8);
        } catch (Exception e) {
            Log.warn("Не сохранил состояние защиты: " + e.getMessage());
        }
    }

    void requestQuit() {
        quit = true;
        Thread current = loop;
        if (current != null) {
            current.interrupt();
        }
    }

    boolean quitRequested() {
        return quit;
    }
}
