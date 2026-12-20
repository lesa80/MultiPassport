package main

import (
	"slices"
	"strconv"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"multipassport.local/v2/internal/device"
)

var queueLock = theme.NewThemedResource(fyne.NewStaticResource("queue-lock.svg", []byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="24" height="24"><path fill="currentColor" fill-rule="evenodd" d="M7 10V7a5 5 0 0 1 10 0v3h3v12H4V10zM9 10h6V7a3 3 0 0 0-6 0zM6 12v8h12v-8z"/></svg>`)))

type queueLabel struct {
	widget.Label
	actions func()
}

func (l *queueLabel) TappedSecondary(*fyne.PointEvent) { l.actions() }

type queueActions struct {
	widget.Button
	name string
}

func (b *queueActions) AccessibilityLabel() string       { return "Действия · " + b.name }
func (b *queueActions) TappedSecondary(*fyne.PointEvent) { b.OnTapped() }

type grip struct {
	widget.Button
	pos fyne.Position
	end func(fyne.Position)
}

func (g *grip) TappedSecondary(*fyne.PointEvent) { g.OnTapped() }
func (g *grip) Dragged(e *fyne.DragEvent)        { g.pos = e.AbsolutePosition }
func (g *grip) DragEnd()                         { g.end(g.pos) }

// Keep the server's fixed interfaces in the same sections as the editable ones.
// Outside entries are never eligible for a local override.
type queueRow struct {
	name, id string
	locked   bool
}

func queueRows(s device.Session, c choice) [3][]queueRow {
	var sections [3][]queueRow
	names := map[string]string{}
	for _, g := range s.Groups {
		names[g.ID] = g.Name
	}
	for j, ids := range c.sections(s) {
		for _, id := range ids {
			sections[j] = append(sections[j], queueRow{names[id], id, !allowed(s, id)})
		}
	}
	for _, g := range s.Outside {
		j := 1
		if g.Disabled {
			j = 2
		}
		sections[j] = append(sections[j], queueRow{g.Name, g.ID, true})
	}
	return sections
}

func (u *ui) queue(scroll *container.Scroll, slot *fyne.Container) fyne.CanvasObject {
	s := u.active.s
	if !s.QueueOnly || len(s.Groups)+len(s.Outside) == 0 {
		return note("Очередью управляет администратор сервера.")
	}
	dir := device.SelectedDir(u.root)
	all, err := readChoice(dir)
	if err != nil {
		return note(err.Error())
	}
	parts := queueRows(s, all[s.Revision])
	list := container.New(layout.NewCustomPaddedVBoxLayout(2))
	bg := canvas.NewRectangle(theme.ButtonColor())
	bg.CornerRadius = 14
	panel := container.NewStack(bg, container.NewPadded(list))
	editable := false
	type anchor struct {
		obj     fyne.CanvasObject
		section int
		id      string
	}
	var targets []anchor
	selected := u.active
	save := func(id string, j int, before string) {
		if u.active != selected || u.page != "" || len(slot.Objects) != 1 || slot.Objects[0] != panel {
			return
		}
		if err := saveChoice(dir, s, id, j, before); err != nil {
			dialog.ShowError(err, u.w)
			return
		}
		// Preserve the scroll position while editing long queues.
		slot.Objects[0] = u.queue(scroll, slot)
		slot.Refresh()
		scroll.Refresh()
	}
	for j, label := range []string{"Очередь", "Только для правил", "Отключённые"} {
		if j > 0 {
			list.Add(widget.NewSeparator())
		}
		caption := canvas.NewText(label, theme.ForegroundColor())
		caption.TextStyle.Bold = true
		head := container.New(layout.NewCustomPaddedLayout(5, 4, 9, 9), caption)
		targets = append(targets, anchor{head, j, ""})
		list.Add(head)
		if len(parts[j]) == 0 {
			msg := "Нет интерфейсов"
			if j == 0 {
				msg = "Очередь пуста"
			}
			empty := container.New(layout.NewCustomPaddedLayout(1, 5, 9, 9), canvas.NewText(msg, theme.ForegroundColor()))
			targets = append(targets, anchor{empty, j, ""})
			list.Add(empty)
		}
		for k, item := range parts[j] {
			id := item.id
			if item.locked {
				name := widget.NewLabel(item.name + " · задано сервером")
				name.Wrapping = fyne.TextWrapWord
				list.Add(container.NewBorder(nil, nil, widget.NewIcon(queueLock), nil, name))
				continue
			}
			editable = true
			more := &queueActions{name: item.name}
			menu := func() {
				items := []*fyne.MenuItem{}
				add := func(text string, dst int, before string) {
					items = append(items, fyne.NewMenuItem(text, func() { save(id, dst, before) }))
				}
				if j == 0 && k > 0 {
					add("Выше", 0, parts[0][k-1].id)
				}
				if j == 0 && k+1 < len(parts[0]) {
					next := ""
					if k+2 < len(parts[0]) {
						next = parts[0][k+2].id
					}
					add("Ниже", 0, next)
				}
				if j == 2 {
					add("Восстановить на прежнем месте", 3, "")
				}
				if j != 0 {
					add("В конец очереди", 0, "")
				}
				if j != 1 {
					add("Перенести в «Только для правил»", 1, "")
				}
				if j != 2 {
					add("Временно отключить", 2, "")
				}
				popup := widget.NewPopUpMenu(fyne.NewMenu("", items...), u.w.Canvas())
				popup.ShowAtRelativePosition(fyne.NewPos(more.Size().Width-popup.MinSize().Width, more.Size().Height), more)
			}
			g := &grip{end: func(pos fyne.Position) {
				// A drop on the toolbar, a locked row or reset must never disable an interface.
				contains := func(obj fyne.CanvasObject) bool {
					return inside(pos, u.a.Driver().AbsolutePositionForObject(obj), obj.Size())
				}
				if !contains(scroll) {
					return
				}
				var dst *anchor
				for i, t := range targets {
					if contains(t.obj) {
						dst = &targets[i]
						break
					}
				}
				if dst == nil || dst.id == id {
					return
				}
				before := dst.id
				if dst.section == 0 && before != "" {
					top := u.a.Driver().AbsolutePositionForObject(dst.obj).Y
					if pos.Y >= top+dst.obj.Size().Height/2 {
						idx := slices.IndexFunc(parts[0], func(row queueRow) bool { return row.id == before }) + 1
						before = ""
						if idx < len(parts[0]) {
							before = parts[0][idx].id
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
			more.Icon = theme.MoreHorizontalIcon()
			more.Importance = widget.LowImportance
			more.OnTapped = menu
			more.ExtendBaseWidget(more)
			name := &queueLabel{actions: menu}
			name.Text = item.name
			name.Wrapping = fyne.TextWrapWord
			name.ExtendBaseWidget(name)
			var left fyne.CanvasObject = g
			if j == 0 {
				rank := canvas.NewText(strconv.Itoa(k+1), theme.ForegroundColor())
				rank.TextStyle.Bold = true
				left = container.NewHBox(g, container.NewCenter(rank))
			}
			row := container.NewBorder(nil, nil, left, more, name)
			targets = append(targets, anchor{row, j, id})
			list.Add(row)
		}
	}
	if editable {
		list.Add(btn("Вернуть порядок сервера", theme.ViewRefreshIcon(), func() { save("", 0, "") }))
	}
	return panel
}

func inside(pos, top fyne.Position, size fyne.Size) bool {
	return pos.X >= top.X && pos.Y >= top.Y && pos.X < top.X+size.Width && pos.Y < top.Y+size.Height
}
