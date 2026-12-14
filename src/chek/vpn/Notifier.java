package chek.vpn;

import java.util.Locale;

final class Notifier {
    private Notifier() {
    }

    static void notice(String message) {
        String flat = message.replace('\r', ' ').replace('\n', ' ');
        boolean windows = System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
        try {
            if (windows) {
                String safe = flat.replace("'", "''");
                Commander.start(WinCollector.powershell(), "-NoProfile", "-Command",
                        "Add-Type -AssemblyName System.Windows.Forms; "
                                + "Add-Type -AssemblyName System.Drawing; "
                                + "$n = New-Object System.Windows.Forms.NotifyIcon; "
                                + "$n.Icon = [System.Drawing.SystemIcons]::Information; "
                                + "$n.Visible = $true; "
                                + "$n.ShowBalloonTip(3000, 'Chek VPN', '" + safe + "', 'Info'); "
                                + "Start-Sleep -Seconds 4; $n.Dispose()");
            } else {
                String safe = flat.replace("\\", "\\\\").replace("\"", "\\\"");
                Commander.start("/usr/bin/osascript", "-e",
                        "display notification \"" + safe + "\" with title \"Chek VPN\"");
            }
        } catch (Exception e) {
            Log.warn("Не удалось показать уведомление: " + e.getMessage());
        }
    }

    static void alert(String message) {
        String flat = message.replace('\r', ' ').replace('\n', ' ');
        boolean windows = System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
        try {
            if (windows) {
                String safe = flat.replace("'", "''");
                Commander.start(WinCollector.powershell(), "-NoProfile", "-Command",
                        "Add-Type -AssemblyName System.Windows.Forms; "
                                + "[System.Windows.Forms.MessageBox]::Show('" + safe
                                + "','Chek VPN',[System.Windows.Forms.MessageBoxButtons]::OK,"
                                + "[System.Windows.Forms.MessageBoxIcon]::Warning) | Out-Null");
            } else {
                String safe = flat.replace("\\", "\\\\").replace("\"", "\\\"");
                Commander.start("/usr/bin/osascript", "-e",
                        "display alert \"Chek VPN\" message \"" + safe + "\" as critical");
            }
        } catch (Exception e) {
            Log.warn("Не удалось показать предупреждение: " + e.getMessage());
        }
    }
}
