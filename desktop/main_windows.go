package main

import (
	"os"
	"path/filepath"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/driver/desktop"
	"golang.org/x/sys/windows"
	"multipassport.local/v2/internal/device"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		println("MultiPassport " + device.Version + " " + previewName())
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "--tun-worker" {
		if worker(os.Args[2:]) != nil {
			os.Exit(1)
		}
		return
	}
	a := app.NewWithID("local.multipassport.windows.preview")

	appearance(a)
	w := a.NewWindow("MultiPassport")
	w.Resize(fyne.NewSize(418, 684))
	base, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err == nil {
		base = filepath.Join(base, "MultiPassport", "Preview")
		err = os.MkdirAll(base, 0700)
	}
	if err != nil {
		dialog.ShowError(err, w)
		w.ShowAndRun()
		return
	}
	name, _ := windows.UTF16PtrFromString("Local\\MultiPassport.Windows.Preview")
	h, err := windows.CreateMutex(nil, false, name)
	if err != nil {
		dialog.ShowInformation("MultiPassport", "Не удалось открыть второй экземпляр. Проверьте значок в трее.", w)
		w.ShowAndRun()
		return
	}
	defer windows.CloseHandle(h)
	u := &ui{a: a, w: w, root: filepath.Join(base, "profile"), store: vault{}, who: owner}
	if tray, ok := a.(desktop.App); ok {
		tray.SetSystemTrayIcon(a.Icon())
		tray.SetSystemTrayWindow(w)
		u.tray = tray
		w.SetCloseIntercept(func() {
			if u.cameraBox != nil {
				u.cameraBox.Hide()
			}
			w.Hide()
		})
	}
	u.render()
	u.restore()
	w.ShowAndRun()
	u.shutdown()
}
