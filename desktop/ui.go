package main

import (
	"bytes"
	"errors"
	"image"
	"image/color"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/storage"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"

	"multipassport.local/v2/internal/device"
)

func btn(label string, icon fyne.Resource, f func()) *widget.Button {
	b := widget.NewButtonWithIcon(label, icon, f)
	b.Importance = widget.LowImportance
	return b
}
func note(msg string) *widget.Label {
	l := widget.NewLabel(msg)
	l.Wrapping = fyne.TextWrapWord
	l.Alignment = fyne.TextAlignCenter
	return l
}
func title(msg string) *canvas.Text {
	l := canvas.NewText(msg, theme.ForegroundColor())
	l.TextStyle.Bold = true
	l.TextSize = 23
	l.Alignment = fyne.TextAlignCenter
	return l
}
func line(label string, ico fyne.Resource, f func()) *widget.Button {
	if chars := []rune(label); len(chars) > 30 {
		label = string(chars[:28]) + "…"
	}
	b := widget.NewButtonWithIcon(label, ico, f)
	b.Alignment = widget.ButtonAlignLeading
	return b
}
func (u *ui) render() {
	rows := device.SavedServers(u.root)
	name := ""
	for _, r := range rows {
		if r.Selected {
			name = r.Name
		}
	}
	action := "Подключиться"
	status := "Отключено"
	if u.p != nil {
		action = "Отключиться"
		status = "Прокси подключён"
		if u.p.tun != nil {
			status = "VPN подключён"
		}
		if u.active == nil {
			status = "Переподключение…"
		}
	} else if u.cancel != nil {
		action = "Отменить"
		status = "Подключение…"
	}
	if u.tray != nil {
		open := func() { u.w.Show(); u.w.RequestFocus() }
		toggle := fyne.NewMenuItem(action, u.toggle)
		if name == "" {
			toggle.Label = "Добавить сервер"
			toggle.Action = func() { open(); u.toggle() }
		}
		toggle.Disabled = u.busy
		quit := fyne.NewMenuItem("Выйти", func() { u.shutdown(); u.a.Quit() })
		quit.IsQuit = true
		quit.Disabled = u.busy
		panelItem := fyne.NewMenuItem("Веб-панель", func() { open(); u.openPanel() })
		panelItem.Disabled = u.active == nil
		u.tray.SetSystemTrayMenu(fyne.NewMenu("MultiPassport", fyne.NewMenuItem("Открыть MultiPassport", open), toggle, panelItem, fyne.NewMenuItem("Проверить обновления", u.updates), quit))
	}
	goPage := func(p string) func() { return func() { u.notice = ""; u.page = p; u.render() } }
	var body fyne.CanvasObject
	header := func(text string) *fyne.Container {
		return container.NewBorder(nil, nil, btn("", theme.NavigateBackIcon(), goPage("")), nil, widget.NewRichTextFromMarkdown("## "+text))
	}
	switch {
	case u.busy:
		body = container.NewCenter(container.NewVBox(title("Привязка устройства"), widget.NewProgressBarInfinite()))
	case u.page == "add" || len(rows) == 0:
		body = u.add(len(rows) > 0)
	case u.page == "servers":
		list := container.NewVBox()
		for _, r := range rows {
			ico := theme.StorageIcon()
			if r.Selected {
				ico = theme.ConfirmIcon()
			}
			choose := line(r.Name, ico, func() {
				if !r.Selected {
					if u.cancel != nil {
						dialog.ShowInformation("Серверы", "Сначала отключитесь от текущего сервера.", u.w)
						return
					}
					if err := device.SelectServer(u.root, r.ID); err != nil {
						dialog.ShowError(err, u.w)
						return
					}
				}
				goPage("")()
			})
			remove := btn("", theme.DeleteIcon(), func() {
				if u.cancel != nil {
					dialog.ShowInformation("Серверы", "Сначала отключитесь от сервера.", u.w)
					return
				}
				d := dialog.NewConfirm("Удалить сервер?", "Для новой привязки потребуется приглашение.", func(ok bool) {
					if !ok || u.cancel != nil {
						return
					}
					if e := device.RemoveServer(u.root, r.ID); e != nil {
						dialog.ShowError(e, u.w)
						return
					}
					u.render()
				}, u.w)
				d.SetConfirmText("Удалить")
				d.SetDismissText("Отмена")
				d.Show()
			})
			addr := r.Address
			if r.Selected && u.active != nil {
				addr = "Подключено · " + u.active.c.Endpoint
			}
			detail := widget.NewLabel(addr)
			detail.Wrapping = fyne.TextWrapWord
			list.Add(container.NewVBox(container.NewBorder(nil, nil, nil, remove, choose), detail))
		}
		if u.cancel == nil {
			list.Add(btn("Добавить сервер", theme.ContentAddIcon(), goPage("add")))
		} else {
			list.Add(note("Отключитесь, чтобы сменить сервер или добавить новый."))
		}
		body = container.NewBorder(header("Серверы"), nil, nil, nil, container.NewVScroll(list))
	case u.page == "queue" && u.active != nil:
		body = container.NewBorder(header("Подключения"), nil, nil, nil, u.queue())
	default:
		content := container.NewVBox(title(status), container.NewCenter(newPower(action, u.p != nil, u.toggle)))
		if u.notice != "" {
			content.Add(note(u.notice))
		}
		content.Add(line(name, theme.StorageIcon(), goPage("servers")))
		if u.active != nil && u.p != nil {
			content.Add(line("Подключения", theme.ListIcon(), goPage("queue")))
			if u.p.tun != nil {
				mode := "Полный режим"
				if u.p.mode.scope == "scoped" {
					mode = "По правилам"
				}
				content.Add(note(mode + " · TUN и DNS проверены"))
			}
			if u.p.addr.IsValid() {
				addr := u.p.addr.String()
				copyAddr := btn(addr, theme.ContentCopyIcon(), func() {
					u.a.Clipboard().SetContent(addr)
					dialog.ShowInformation("Адрес скопирован", "Укажите этот HTTP-прокси в приложении для HTTPS-соединений.", u.w)
				})
				content.Add(copyAddr)
				if u.p.tun == nil {
					content.Add(note("Только для приложений с этим прокси."))
				}
			}
		} else if u.cancel == nil {
			content.Add(note("Режим подключения задаётся на сервере."))
		}
		panel := btn("Веб-панель", theme.NavigateNextIcon(), u.openPanel)
		if u.active == nil {
			panel.Disable()
		}
		version := btn("2.3.0 · Preview 2", theme.ViewRefreshIcon(), u.updates)

		body = container.NewBorder(nil, container.NewHBox(panel, layout.NewSpacer(), version), nil, nil, container.NewVScroll(content))
	}
	u.w.SetContent(container.NewPadded(body))
}

func (u *ui) add(back bool) fyne.CanvasObject {
	entry := widget.NewPasswordEntry()
	entry.SetPlaceHolder("Код приглашения MP2")
	pair := func() { u.pair(strings.TrimSpace(entry.Text)) }
	entry.OnSubmitted = func(string) { pair() }
	ok := widget.NewButton("Продолжить", pair)
	ok.Importance = widget.HighImportance
	file := widget.NewButtonWithIcon("Открыть QR-код из файла", theme.FileImageIcon(), func() {
		d := dialog.NewFileOpen(func(r fyne.URIReadCloser, err error) {
			if err != nil {
				dialog.ShowError(err, u.w)
				return
			}
			if r == nil {
				return
			}
			go func() {
				defer r.Close()
				code, e := decode(r)
				fyne.Do(func() {
					if e != nil {
						dialog.ShowError(e, u.w)
						return
					}
					u.pair(code)
				})
			}()
		}, u.w)
		d.SetFilter(storage.NewExtensionFileFilter([]string{".png", ".jpg", ".jpeg"}))
		d.SetConfirmText("Открыть")
		d.SetDismissText("Отмена")
		d.Show()
	})
	icon := canvas.NewImageFromResource(fyne.NewStaticResource("client.png", mark))
	icon.SetMinSize(fyne.NewSize(70, 70))
	icon.FillMode = canvas.ImageFillContain
	paste := btn("", theme.ContentPasteIcon(), func() { entry.SetText(strings.TrimSpace(u.a.Clipboard().Content())) })
	list := container.NewVBox(container.NewGridWrap(fyne.NewSize(1, 26), canvas.NewRectangle(color.Transparent)), container.NewCenter(icon), title("Добавьте сервер"), note("Попросите администратора прислать QR-код или код приглашения."), widget.NewButtonWithIcon("Сканировать QR-код", theme.MediaPhotoIcon(), u.scan), file, note("или"), container.NewBorder(nil, nil, nil, paste, entry), ok)
	if back {
		list.Add(btn("К списку серверов", theme.NavigateBackIcon(), func() { u.page = "servers"; u.render() }))
	}
	return container.NewVScroll(container.NewPadded(list))
}
func decode(r io.Reader) (string, error) {
	bad := errors.New("нужен читаемый QR-код MultiPassport в PNG или JPEG до 12 МБ и 16 Мп")
	raw, e := io.ReadAll(io.LimitReader(r, (12<<20)+1))
	if e != nil || len(raw) > 12<<20 {
		return "", bad
	}
	info, _, e := image.DecodeConfig(bytes.NewReader(raw))
	if e != nil || info.Width < 1 || info.Height < 1 || info.Width > 16000000/info.Height {
		return "", bad
	}
	im, _, e := image.Decode(bytes.NewReader(raw))
	if e != nil {
		return "", bad
	}
	return decodeFrame(im)
}
func decodeFrame(im image.Image) (string, error) {
	bad := errors.New("В кадре нет действующего формата QR-кода MultiPassport")
	bm, e := gozxing.NewBinaryBitmapFromImage(im)
	if e != nil {
		return "", bad
	}
	res, e := qrcode.NewQRCodeReader().Decode(bm, map[gozxing.DecodeHintType]interface{}{gozxing.DecodeHintType_TRY_HARDER: true})
	if e != nil {
		return "", bad
	}
	code := strings.TrimSpace(res.GetText())
	if _, e = device.InvitationAddresses(code); e != nil {
		return "", bad
	}
	return code, nil
}

// The dial keeps the native Fyne button's keyboard focus and activation.
type power struct {
	widget.Button
	on bool
}

func newPower(label string, on bool, f func()) *power {
	p := &power{on: on}
	p.Text = label
	p.OnTapped = f
	p.ExtendBaseWidget(p)
	return p
}
func (p *power) CreateRenderer() fyne.WidgetRenderer {
	fill := color.NRGBA{29, 100, 215, 255}
	if p.on {
		fill = color.NRGBA{0, 125, 105, 255}
	}
	ring := canvas.NewCircle(color.NRGBA{fill.R, fill.G, fill.B, 30})
	ring.StrokeColor = fill
	ring.StrokeWidth = 1
	circle := canvas.NewCircle(fill)
	icon := canvas.NewImageFromResource(fyne.NewStaticResource("power.svg", []byte("<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 48 48' width='48' height='48'><path d='M24 4v19M12 10a18 18 0 1 0 24 0' stroke='white' stroke-width='3.3' stroke-linecap='round' fill='none'/></svg>")))
	icon.SetMinSize(fyne.NewSize(46, 46))
	icon.FillMode = canvas.ImageFillContain
	label := canvas.NewText(p.Text, color.White)
	label.Alignment = fyne.TextAlignCenter
	label.TextStyle.Bold = true
	label.TextSize = 15
	fixed := func(size float32, o fyne.CanvasObject) fyne.CanvasObject {
		return container.NewCenter(container.NewGridWrap(fyne.NewSize(size, size), o))
	}
	return widget.NewSimpleRenderer(container.NewStack(fixed(187, ring), fixed(165, circle), container.NewCenter(container.NewVBox(icon, label))))
}
