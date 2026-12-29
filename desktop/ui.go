package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"image/color"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"math"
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
	if u.trafficCancel != nil {
		u.trafficCancel()
		u.trafficCancel = nil
	}
	u.pathGeneration++
	if u.pathCancel != nil {
		u.pathCancel()
		u.pathCancel = nil
	}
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
		panelItem := fyne.NewMenuItem("Веб-интерфейс", func() { open(); u.openPanel() })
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
	case u.page == "traffic" && u.active != nil && u.p != nil:
		body = container.NewBorder(header("Трафик"), nil, nil, nil, container.NewVScroll(u.trafficView(true, nil)))
	case u.page == "servers":
		list := container.NewVBox()
		type detailRow struct {
			id, addr string
			label    *widget.Label
		}
		var pending []detailRow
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
			active := ""
			if r.Selected && u.active != nil {
				active = u.active.c.Endpoint
			}
			paths := r.Paths
			found := false
			for _, path := range paths {
				found = found || active == path.Address
			}
			if active != "" && !found {
				paths = append(paths, device.ServerPath{Address: active, External: device.ExternalEndpoint(active)})
			}
			list.Add(container.NewBorder(nil, nil, nil, remove, choose))
			for _, path := range paths {
				kind := "Локальный"
				if path.External {
					kind = "Внешний"
				}
				detail := widget.NewLabel(kind + " · " + path.Address)
				detail.Wrapping = fyne.TextWrapWord
				status := widget.NewLabel("Проверка…")
				if path.Address == active {
					status.SetText("Активен")
					status.Importance = widget.SuccessImportance
					status.TextStyle = fyne.TextStyle{Bold: true}
				} else {
					pending = append(pending, detailRow{r.ID, path.Address, status})
				}
				list.Add(container.NewBorder(nil, nil, nil, status, detail))
			}
			if r.Selected && u.active != nil && u.p != nil && u.p.tun != nil && u.p.addr.IsValid() {
				list.Add(container.NewBorder(nil, nil, widget.NewLabel("Прокси"), nil, u.copyProxy()))
			}
		}
		if u.cancel == nil {
			list.Add(btn("Добавить сервер", theme.ContentAddIcon(), goPage("add")))
		} else {
			list.Add(note("Отключитесь, чтобы сменить сервер или добавить новый."))
		}
		top := header("Серверы")
		if len(pending) > 0 {
			refresh := btn("Проверить снова", theme.ViewRefreshIcon(), u.render)
			refresh.Disable()
			top = container.NewBorder(nil, nil, nil, refresh, top)
			ctx, cancel := context.WithCancel(context.Background())
			u.pathCancel = cancel
			version, root, vault := u.pathGeneration, u.root, u.store
			go func() {
				answers := device.ProbePaths(ctx, root, vault, serverLookup, prepareClient)
				if ctx.Err() != nil {
					return
				}
				fyne.Do(func() {
					if version != u.pathGeneration || ctx.Err() != nil {
						return
					}
					for _, row := range pending {
						ok, known := answers[row.id][row.addr]
						switch {
						case !known:
							row.label.SetText("Не проверен")
						case ok:
							row.label.SetText("Доступен")
						default:
							row.label.SetText("Нет связи")
						}
					}
					refresh.Enable()
				})
			}()
		}
		body = container.NewBorder(top, nil, nil, nil, container.NewVScroll(list))
	default:
		connected := u.active != nil && u.p != nil
		content := container.NewVBox(title(status))
		scroll := container.NewVScroll(content)
		if connected && u.p.tun != nil {
			mode := "Полный режим"
			if u.p.mode.scope == "scoped" {
				mode = "По правилам"
			}
			content.Add(container.NewCenter(canvas.NewText(mode+" · DNS проверен", theme.ForegroundColor())))
		}
		content.Add(container.NewCenter(newPower(action, connected, u.toggle)))
		if u.notice != "" {
			content.Add(note(u.notice))
		}
		if connected {
			location := "В локальной сети"
			if device.ExternalEndpoint(u.active.c.Endpoint) {
				location = "Через интернет"
			}
			content.Add(u.trafficView(false, goPage("traffic")))
			content.Add(serverLine(name, location, goPage("servers")))
			if u.p.tun == nil && u.p.addr.IsValid() {
				content.Add(u.copyProxy())
			}
			slot := container.NewStack()
			slot.Add(u.queue(scroll, slot))
			content.Add(slot)
		} else {
			content.Add(line(name, theme.StorageIcon(), goPage("servers")))
			if u.cancel == nil {
				content.Add(note("Режим подключения задаётся на сервере."))
			}
		}
		panel := btn("Веб-интерфейс", theme.NavigateNextIcon(), u.openPanel)
		if !connected {
			panel.Disable()
		}
		version := btn(device.Version+" · "+previewName(), theme.ViewRefreshIcon(), u.updates)
		body = container.NewBorder(nil, container.NewHBox(panel, layout.NewSpacer(), version), nil, nil, scroll)
	}
	u.w.SetContent(container.NewPadded(body))
}

func serverLine(name, location string, open func()) fyne.CanvasObject {
	label := widget.NewLabelWithStyle(name, fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	label.Truncation = fyne.TextTruncateEllipsis
	place := canvas.NewText(location, theme.ForegroundColor())
	place.TextSize = 13
	row := container.NewBorder(nil, nil, container.NewCenter(widget.NewIcon(theme.StorageIcon())), container.NewHBox(container.NewCenter(place), widget.NewIcon(theme.NavigateNextIcon())), label)
	return container.NewStack(widget.NewButton("", open), container.NewPadded(row))
}

func (u *ui) copyProxy() fyne.CanvasObject {
	addr := u.p.addr.String()
	return btn(addr, theme.ContentCopyIcon(), func() {
		u.a.Clipboard().SetContent(addr)
		dialog.ShowInformation("Адрес скопирован", "Укажите этот HTTP-прокси в приложении для HTTPS-соединений.", u.w)
	})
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
	reader := qrcode.NewQRCodeReader()
	res, e := reader.Decode(bm, map[gozxing.DecodeHintType]interface{}{gozxing.DecodeHintType_TRY_HARDER: true})
	if e != nil {
		// For straight-on codes the quiet zone can be more reliable than
		// locating alignment patterns. Reuse the already binarized frame.
		res, e = reader.Decode(bm, map[gozxing.DecodeHintType]interface{}{gozxing.DecodeHintType_PURE_BARCODE: true})
	}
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
	light, dark := "#3279ed", "#1851b9"
	if p.on {
		light, dark = "#079a7b", "#006853"
	}
	var svg strings.Builder
	fmt.Fprintf(&svg, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 160 160" width="160" height="160">
        <defs><linearGradient id="fill" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="%s"/><stop offset="1" stop-color="%s"/></linearGradient></defs>
        <circle cx="80" cy="80" r="79" stroke="%s" stroke-opacity=".25" fill="none"/>
        <circle cx="80" cy="80" r="65" fill="url(#fill)"/>
        <path stroke="%s" stroke-opacity=".55" d="`, light, dark, light, light)
	for i := range 72 {
		y, x := math.Sincos(float64(i) * math.Pi / 36)
		fmt.Fprintf(&svg, "M%.2f %.2fL%.2f %.2f", 80+70*x, 80+70*y, 80+74*x, 80+74*y)
	}
	svg.WriteString(`"/></svg>`)
	dial := canvas.NewImageFromResource(fyne.NewStaticResource("dial-"+dark+".svg", []byte(svg.String())))
	dial.SetMinSize(fyne.NewSize(168, 168))
	dial.FillMode = canvas.ImageFillContain
	icon := canvas.NewImageFromResource(fyne.NewStaticResource("power.svg", []byte("<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 48 48' width='48' height='48'><path d='M24 4v19M12 10a18 18 0 1 0 24 0' stroke='white' stroke-width='3.3' stroke-linecap='round' fill='none'/></svg>")))
	icon.SetMinSize(fyne.NewSize(35, 35))
	icon.FillMode = canvas.ImageFillContain
	label := canvas.NewText(p.Text, color.White)
	label.Alignment = fyne.TextAlignCenter
	label.TextStyle.Bold = true
	label.TextSize = 14
	return widget.NewSimpleRenderer(container.NewStack(dial, container.NewCenter(container.NewVBox(icon, label))))
}
