package check.vpn;

import java.awt.AWTException;
import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.EventQueue;
import java.awt.Graphics2D;
import java.awt.Image;
import java.awt.MenuItem;
import java.awt.PopupMenu;
import java.awt.RenderingHints;
import java.awt.SystemTray;
import java.awt.TrayIcon;
import java.awt.image.BufferedImage;

/** Иконка в трее: статус «Включено» или «Выключено» и переключатель защиты. */
final class TrayUi {
    private final GuardSwitch guard;
    private TrayIcon icon;
    private MenuItem statusItem;
    private MenuItem situationItem;
    private MenuItem toggleItem;

    TrayUi(GuardSwitch guard) {
        this.guard = guard;
    }

    void install() {
        if (!SystemTray.isSupported()) {
            Log.warn("Трей недоступен, сторож работает без иконки.");
            return;
        }
        try {
            EventQueue.invokeAndWait(this::addIcon);
        } catch (Exception e) {
            Log.warn("Не удалось показать иконку в трее: " + e.getMessage());
        }
    }

    private void addIcon() {
        PopupMenu menu = new PopupMenu();
        statusItem = new MenuItem(stateText());
        statusItem.setEnabled(false);
        situationItem = new MenuItem("Смотрю сеть…");
        situationItem.setEnabled(false);
        toggleItem = new MenuItem(toggleText());
        toggleItem.addActionListener(event -> {
            guard.setEnabled(!guard.enabled());
            Log.info(guard.enabled() ? "Защита включена." : "Защита выключена.");
            refresh();
        });
        MenuItem quit = new MenuItem("Выход");
        quit.addActionListener(event -> {
            remove();
            guard.requestQuit();
        });
        menu.add(statusItem);
        menu.add(situationItem);
        menu.addSeparator();
        menu.add(toggleItem);
        menu.addSeparator();
        menu.add(quit);

        icon = new TrayIcon(draw(guard.enabled()), "Check VPN — " + stateText(), menu);
        icon.setImageAutoSize(true);
        try {
            SystemTray.getSystemTray().add(icon);
            Log.info("Иконка в трее: " + stateText());
        } catch (AWTException e) {
            Log.warn("Не удалось добавить иконку в трей: " + e.getMessage());
            icon = null;
        }
    }

    boolean balloon(String text) {
        TrayIcon current = icon;
        if (current == null || text == null || text.isBlank()) {
            return false;
        }
        EventQueue.invokeLater(() -> current.displayMessage("Check VPN", text, TrayIcon.MessageType.INFO));
        return true;
    }

    void setSituation(String text) {
        String line = text == null || text.isBlank() ? "Смотрю сеть…" : text;
        EventQueue.invokeLater(() -> {
            if (situationItem != null) {
                situationItem.setLabel(line);
            }
            if (icon != null) {
                icon.setToolTip("Check VPN — " + line);
            }
        });
    }

    private void refresh() {
        Runnable update = () -> {
            if (statusItem != null) {
                statusItem.setLabel(stateText());
            }
            if (toggleItem != null) {
                toggleItem.setLabel(toggleText());
            }
            if (icon != null) {
                icon.setImage(draw(guard.enabled()));
                icon.setToolTip("Check VPN — " + stateText());
            }
        };
        if (EventQueue.isDispatchThread()) {
            update.run();
        } else {
            EventQueue.invokeLater(update);
        }
    }

    private void remove() {
        if (icon != null) {
            SystemTray.getSystemTray().remove(icon);
            icon = null;
        }
    }

    private String stateText() {
        return guard.enabled() ? "Включено" : "Выключено";
    }

    private String toggleText() {
        return guard.enabled() ? "Выключить" : "Включить";
    }

    static Image draw(boolean enabled) {
        int size = 18;
        BufferedImage image = new BufferedImage(size, size, BufferedImage.TYPE_INT_ARGB);
        Graphics2D graphics = image.createGraphics();
        graphics.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        graphics.setColor(enabled ? new Color(24, 140, 72) : new Color(150, 150, 150));
        graphics.fillOval(1, 1, size - 2, size - 2);
        graphics.setColor(Color.WHITE);
        graphics.setStroke(new BasicStroke(2f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
        if (enabled) {
            graphics.drawPolyline(new int[]{4, 8, 14}, new int[]{9, 13, 5}, 3);
        } else {
            graphics.drawLine(5, 5, 13, 13);
            graphics.drawLine(13, 5, 5, 13);
        }
        graphics.dispose();
        return image;
    }
}
