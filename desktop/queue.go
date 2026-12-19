package main

import (
	"slices"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"multipassport.local/v2/internal/device"
)

type grip struct {
	widget.Button
	y   float32
	end func(float32)
}

func (g *grip) Dragged(e *fyne.DragEvent) { g.y = e.AbsolutePosition.Y }
func (g *grip) DragEnd()                  { g.end(g.y) }

func (u *ui) queue() fyne.CanvasObject {
	s := u.active.s
	dir := device.SelectedDir(u.root)
	all, err := readChoice(dir)
	if err != nil {
		return note(err.Error())
	}
	parts := all[s.Revision].sections(s)
	names := map[string]string{}
	for _, g := range s.Groups {
		names[g.ID] = g.Name
	}
	list := container.NewVBox()
	if !s.QueueOnly || len(s.Groups) == 0 {
		return note("Очередью управляет администратор сервера.")
	}
	list.Add(note("Перетащите за значок слева или нажмите «…». Явные правила продолжают действовать."))
	type anchor struct {
		obj     fyne.CanvasObject
		section int
		id      string
	}
	var targets []anchor
	selected := u.active
	save := func(id string, j int, before string) {
		if u.active != selected || u.page != "queue" {
			return
		}
		if err := saveChoice(dir, s, id, j, before); err != nil {
			dialog.ShowError(err, u.w)
			return
		}
		u.render()
	}
	for j, label := range []string{"Очередь", "Только для правил", "Отключены"} {
		head := widget.NewLabelWithStyle(label, fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
		targets = append(targets, anchor{head, j, ""})
		list.Add(head)
		if len(parts[j]) == 0 {
			list.Add(widget.NewLabel("Нет интерфейсов"))
		}
		for k, id := range parts[j] {
			menu := func() {
				items := []*fyne.MenuItem{}
				add := func(text string, dst int, before string) {
					items = append(items, fyne.NewMenuItem(text, func() { save(id, dst, before) }))
				}
				if j == 0 && k > 0 {
					add("Выше", 0, parts[0][k-1])
				}
				if j == 0 && k+1 < len(parts[0]) {
					next := ""
					if k+2 < len(parts[0]) {
						next = parts[0][k+2]
					}
					add("Ниже", 0, next)
				}
				if j == 2 {
					add("Включить на прежнем месте", 3, "")
				}
				if j != 0 {
					add("В очередь", 0, "")
				}
				if j != 1 {
					add("Только для правил", 1, "")
				}
				if j != 2 {
					add("Отключить в очереди", 2, "")
				}
				popup := widget.NewPopUpMenu(fyne.NewMenu("", items...), u.w.Canvas())
				popup.ShowAtPosition(fyne.NewPos((u.w.Canvas().Size().Width-popup.MinSize().Width)/2, 100))
			}
			g := &grip{end: func(y float32) {
				var dst *anchor
				for i, t := range targets {
					top := u.a.Driver().AbsolutePositionForObject(t.obj).Y
					if y < top {
						break
					}
					dst = &targets[i]
				}
				if dst == nil || dst.id == id || y < 0 || y > u.w.Canvas().Size().Height {
					return
				}
				before := dst.id
				if dst.section == 0 && before != "" {
					top := u.a.Driver().AbsolutePositionForObject(dst.obj).Y
					if y >= top+dst.obj.Size().Height/2 {
						idx := slices.Index(parts[0], before) + 1
						before = ""
						if idx < len(parts[0]) {
							before = parts[0][idx]
						}
					}
				}
				if before != id {
					save(id, dst.section, before)
				}
			}}
			g.Icon = theme.MenuIcon()
			g.Importance = widget.LowImportance
			g.OnTapped = menu
			g.ExtendBaseWidget(g)
			name := widget.NewLabel(names[id])
			name.Wrapping = fyne.TextWrapWord
			row := container.NewBorder(nil, nil, g, btn("", theme.MoreHorizontalIcon(), menu), name)
			targets = append(targets, anchor{row, j, id})
			list.Add(row)
		}
	}
	if len(s.Outside) > 0 {
		list.Add(widget.NewLabelWithStyle("Задано сервером", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}))
		for _, g := range s.Outside {
			status := "только для правил"
			if g.Disabled {
				status = "отключено"
			}
			l := widget.NewLabel(g.Name + " · " + status)
			l.Wrapping = fyne.TextWrapWord
			list.Add(l)
		}
	}
	list.Add(btn("Вернуть порядок сервера", theme.ViewRefreshIcon(), func() { save("", 0, "") }))
	return container.NewVScroll(list)
}
