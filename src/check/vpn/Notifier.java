package check.vpn;

import java.util.Locale;

final class Notifier {
    private static TrayUi tray;

    private Notifier() {
    }

    static void bind(TrayUi ui) {
        tray = ui;
    }

    static void show(String message) {
        String flat = message.replace('\r', ' ').replace('\n', ' ').trim();
        if (flat.length() > 180) {
            flat = flat.substring(0, 180);
        }
        if (tray != null && tray.balloon(flat)) {
            return;
        }
        boolean windows = System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
        try {
            if (windows) {
                return;
            }
            String safe = flat.replace("\\", "\\\\").replace("\"", "\\\"");
            Commander.start("/usr/bin/osascript", "-e",
                    "display notification \"" + safe + "\" with title \"Check VPN\"");
        } catch (Exception e) {
            Log.warn("Не удалось показать уведомление: " + e.getMessage());
        }
    }
}
