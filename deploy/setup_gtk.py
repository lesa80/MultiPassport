"""First launch on a GTK desktop. Never publish setup or its keys on the network."""
from concurrent.futures import ThreadPoolExecutor
import ctypes.util

import gi
gi.require_version("Gtk", "3.0")
from gi.repository import Gio, GLib, Gtk

from controller import Controller
from first_run import TRAY, UNIT, addresses, create, dns_warning, ensure_new, ready, systemctl


def show_error(parent, error: Exception) -> None:
    dialog = Gtk.MessageDialog(transient_for=parent, modal=True, message_type=Gtk.MessageType.ERROR,
                               buttons=Gtk.ButtonsType.CLOSE, text="MultiPassport")
    dialog.format_secondary_text(str(error))
    dialog.run()
    dialog.destroy()


def launch(tray: bool) -> str:
    if tray:
        systemctl("enable", "--now", TRAY)
    systemctl("start", UNIT)
    return Controller().panel_url()


def desktop() -> None:
    Gtk.Window.set_default_icon_name("multipassport-server")
    window = Gtk.Dialog(title="MultiPassport")
    window.set_resizable(False)
    pane = window.get_content_area()
    pane.set_border_width(22)
    pane.set_spacing(14)
    pane.set_size_request(450, -1)
    window.add_button("Отмена", Gtk.ResponseType.CANCEL)
    action = window.add_button("Запустить и открыть панель", Gtk.ResponseType.OK)
    action.get_style_context().add_class("suggested-action")
    status = Gtk.Label(xalign=0)
    status.set_line_wrap(True)
    status.set_max_width_chars(53)
    configured = ready()
    tray = Gtk.CheckButton(label="Показывать значок в трее при входе")
    try:
        if not configured:
            ensure_new()
            heading = Gtk.Label(xalign=0)
            heading.set_markup("<big><b>Настройка сервера</b></big>")
            pane.add(heading)
            grid = Gtk.Grid(column_spacing=14, row_spacing=10)
            pane.add(grid)
            name = Gtk.Entry(text="MultiPassport", max_length=48, hexpand=True)
            local = Gtk.ComboBoxText()
            for addr, device in addresses().items():
                local.append(addr, f"{addr}  ·  {device}")
            local.set_active(0)
            port = Gtk.SpinButton.new_with_range(1024, 65535, 1)
            port.set_value(18784)
            external = Gtk.Entry(placeholder_text="IPv4:порт · необязательно")
            fields = [("Название", name), ("Локальная сеть", local), ("Порт TCP", port), ("Внешний адрес", external)]
            for row, (label, widget) in enumerate(fields):
                grid.attach(Gtk.Label(label=label, xalign=0), 0, row, 1, 1)
                grid.attach(widget, 1, row, 1, 1)
            auto = Gtk.CheckButton(label="Запускать сервер при входе")
            auto.set_active(True)
            pane.add(auto)
            legacy = Gtk.CheckButton(label="Клиенты macOS до 36 или Android до 16 · добавить правило example.org:443")
            pane.add(legacy)
            if ctypes.util.find_library("ayatana-appindicator3"):
                pane.add(tray)
            status.set_text("Выход через LAN или Wi-Fi. По умолчанию без правил. "
                            "Внешний доступ включается отдельно для каждого устройства.")
        else:
            status.set_text("Открыть панель на этом компьютере? Остановленный сервер запустится.")
        pane.add(status)
        window.show_all()
        if configured and Controller().active(UNIT):
            window.hide()
        else:
            if window.run() != Gtk.ResponseType.OK:
                return
        while True:
            window.set_sensitive(False)
            settings = None if configured else (
                name.get_text(), local.get_active_id(), port.get_value_as_int(), external.get_text(), auto.get_active(), legacy.get_active())
            want_tray = tray.get_active()
            status.set_text("Проверяем настройки и запускаем сервер…")
            def apply():
                if settings:
                    create(*settings)
                return launch(want_tray), dns_warning() if settings else ""

            with ThreadPoolExecutor(max_workers=1) as pool:
                future = pool.submit(apply)
                loop = GLib.MainLoop()
                GLib.timeout_add(80, lambda: True if not future.done() else loop.quit())
                loop.run()
            window.set_sensitive(True)
            try:
                url, warning = future.result()
                if settings:
                    done = Gtk.MessageDialog(transient_for=window, modal=True,
                                             message_type=Gtk.MessageType.WARNING if warning else Gtk.MessageType.INFO,
                                             text="Сервер запущен")
                    done.format_secondary_text((warning + "\n\n" if warning else "") +
                                               "Выберите «Устройства → Добавить устройство» в панели "
                                               "и отсканируйте QR-код в клиенте.\n\n"
                                               "Настройте VPN в разделе «Подключения», а маршруты сервера — в «Системных маршрутах».")
                    done.add_button("Открыть панель", Gtk.ResponseType.OK)
                    answer = done.run()
                    done.destroy()
                    if answer != Gtk.ResponseType.OK:
                        return
                Gio.AppInfo.launch_default_for_uri(url, None)
                return
            except Exception as error:
                show_error(window, error)
                if ready():
                    return
                status.set_text("Исправьте настройки и повторите запуск.")
                if window.run() != Gtk.ResponseType.OK:
                    return
    except Exception as error:
        show_error(window, error)
    finally:
        window.destroy()
