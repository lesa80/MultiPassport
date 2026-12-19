"""MultiPassport server control for a Linux StatusNotifierItem host."""
import ctypes as ct
import signal
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import gi
gi.require_version("Gtk", "3.0")
from gi.repository import Gio, GLib, Gtk

from controller import Controller, State


class Indicator:
    """Use the installed Ayatana GTK3 library even on systems without its typelib."""

    def __init__(self, menu: Gtk.Menu) -> None:
        self.lib = lib = ct.CDLL("libayatana-appindicator3.so.1")
        lib.app_indicator_new.argtypes = [ct.c_char_p, ct.c_char_p, ct.c_int]
        lib.app_indicator_new.restype = ct.c_void_p
        self.ptr = lib.app_indicator_new(b"multipassport-server", b"multipassport-tray", 2)
        if not self.ptr:
            raise RuntimeError("Ошибка создания индикатора")
        get_ptr = ct.pythonapi.PyCapsule_GetPointer
        get_ptr.restype = ct.c_void_p
        get_ptr.argtypes = [ct.py_object, ct.c_char_p]
        self.call("set_title", b"MultiPassport 2.3.0")
        self.call("set_icon_theme_path", str(Path(__file__).parent).encode())
        self.call("set_menu", ct.c_void_p(get_ptr(menu.__gpointer__, None)))
        self.call("set_status", 1)

    def call(self, method: str, *args) -> None:
        fn = getattr(self.lib, "app_indicator_" + method)
        fn.restype = None
        fn(ct.c_void_p(self.ptr), *args)

    def icon(self, on: bool) -> None:
        name = b"multipassport-tray" if on else b"multipassport-off"
        self.call("set_icon_full", name, b"MultiPassport")


class Tray:
    def __init__(self) -> None:
        self.ctrl = Controller()
        self.pool = ThreadPoolExecutor(max_workers=1)
        self.busy = False
        self.checking = False
        self.current = None
        self.menu = Gtk.Menu()
        self.status = self.item("MultiPassport · Проверка…")
        self.status.set_sensitive(False)
        self.menu.append(Gtk.SeparatorMenuItem())
        self.open = self.item("Открыть интерфейс", lambda: self.task(self.ctrl.panel_url, self.launch))
        self.restart = self.item("Перезапустить сервер", self.do_restart)
        self.enable = self.item("Включить сервер", lambda: self.toggle(True))
        self.disable = self.item("Отключить и вернуть настройки", lambda: self.toggle(False))
        self.menu.append(Gtk.SeparatorMenuItem())
        self.exit = self.item("Выход", self.quit)
        self.menu.show_all()
        self.indicator = Indicator(self.menu)
        self.render()
        self.refresh()
        GLib.timeout_add_seconds(5, self.refresh)

    def item(self, title, handler=None):
        item = Gtk.MenuItem.new_with_label(title)
        if handler:
            item.connect("activate", lambda _: self.invoke(handler))
        self.menu.append(item)
        return item

    def invoke(self, handler) -> None:
        if not self.busy:
            handler()

    def render(self) -> None:
        s = self.current
        online = bool(s and s.proxy)
        label = s.title if s else "Проверка состояния…"
        if self.busy:
            label = "Выполняется…"
        self.status.set_label("MultiPassport · " + label)
        self.indicator.icon(online)
        self.open.set_sensitive(online and not self.busy)
        self.restart.set_sensitive(online and not self.busy)
        self.enable.set_visible(s is not None and not (s.proxy and s.gateway is not False))
        self.disable.set_visible(bool(s and (s.proxy or s.gateway)))
        for item in (self.enable, self.disable, self.exit):
            item.set_sensitive(item.get_visible() and not self.busy)

    def refresh(self) -> bool:
        if not self.busy and not self.checking:
            self.checking = True
            def update(future):
                self.checking = False
                if self.busy:
                    return
                try:
                    state = future.result()
                except Exception:
                    state = None
                if state != self.current:
                    self.current = state
                    self.render()
            self.pool.submit(self.ctrl.state).add_done_callback(lambda f: GLib.idle_add(update, f))
        return True

    def dialog(self, title, body, action=None, tray_only=False):
        window = Gtk.MessageDialog(message_type=Gtk.MessageType.QUESTION if action else Gtk.MessageType.ERROR,
                                   text=title, modal=True)
        window.set_title("MultiPassport")
        window.format_secondary_text(body)
        window.add_button("Отмена" if action else "Закрыть", Gtk.ResponseType.CANCEL)
        if tray_only:
            window.add_button("Только значок", Gtk.ResponseType.CLOSE)
        if action:
            window.add_button(action, Gtk.ResponseType.OK)
        window.set_default_response(Gtk.ResponseType.CANCEL)
        window.present()
        result = window.run()
        window.destroy()
        return result

    def task(self, fn, done=None) -> None:
        self.busy = True
        self.render()
        def complete(future):
            try:
                result = future.result()
                if done:
                    done(result)
            except Exception as exc:
                self.dialog("Действие не выполнено", str(exc)[:450])
            finally:
                self.busy = False
                self.render()
                self.refresh()
        self.pool.submit(fn).add_done_callback(lambda f: GLib.idle_add(complete, f))

    def launch(self, url: str) -> None:
        try:
            Gio.AppInfo.launch_default_for_uri(url, None)
        except GLib.Error:
            self.dialog("Не удалось открыть панель", "Проверьте браузер по умолчанию.")

    def do_restart(self) -> None:
        body = ("Сначала проверим прямые маршруты к шлюзу VPN. Затем прокси закроет текущие "
                "соединения и очистит журнал. Откройте панель заново из меню.")
        if self.current and self.current.gateway is None:
            body = "Текущие соединения закроются. После перезапуска откройте панель заново."
        elif self.current and not self.current.gateway:
            body += ("\n\nLinux запросит подтверждение для включения службы маршрутов "
                     "и её автозапуска. Если VPN уже подключён через другой туннель, "
                     "переподключите его после запуска.")
        if self.dialog("Перезапустить прокси-сервер?",
                       body,
                       "Перезапустить") == Gtk.ResponseType.OK:
            self.task(self.ctrl.restart)

    def toggle(self, enabled: bool, exiting=False) -> None:
        expected = self.current
        if not expected:
            return
        title = "Включить прокси-сервер?" if enabled else "Отключить прокси-сервер?"
        action = "Включить" if enabled else "Отключить"
        body = ("Будут применены сохранённые правила и прямые маршруты к шлюзу VPN." if enabled else
                "Соединения прокси закроются. Маршруты MultiPassport к шлюзу VPN будут сняты. "
                "VPN-клиенты останутся запущены, но связь с удалённой сетью может прерваться.")
        if expected.gateway is None:
            body = "Будут применены сохранённые правила." if enabled else "Соединения прокси закроются."
        if exiting:
            title, action = "Выйти из MultiPassport?", "Отключить и выйти"
            body += "\n\n«Только значок» оставит сервер и маршруты без изменений."
        if expected.gateway is not None and expected.gateway != enabled:
            body += "\n\nLinux запросит подтверждение для изменения службы маршрутов и её автозапуска."
        answer = self.dialog(title, body, action, exiting)
        if answer == Gtk.ResponseType.CLOSE and exiting:
            Gtk.main_quit()
        elif answer == Gtk.ResponseType.OK:
            self.task(lambda: self.ctrl.switch(enabled, expected),
                      (lambda _: Gtk.main_quit()) if exiting else None)

    def quit(self) -> None:
        if self.current and not self.current.proxy and not self.current.gateway:
            Gtk.main_quit()
        elif self.current:
            self.toggle(False, exiting=True)
        elif self.dialog("Закрыть значок?", "Состояние сервера неизвестно. Службы останутся без изменений.",
                         "Закрыть") == Gtk.ResponseType.OK:
            Gtk.main_quit()


if __name__ == "__main__":
    GLib.set_prgname("multipassport-tray")
    GLib.set_application_name("MultiPassport")
    if not Gtk.init_check(sys.argv)[0]:
        sys.exit("Нет графической сессии")
    tray = Tray()
    GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, signal.SIGTERM, Gtk.main_quit)
    Gtk.main()
    tray.pool.shutdown(wait=True)
