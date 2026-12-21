package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"

	"multipassport.local/v2/internal/device"
)

func TestHomeLockedSections(t *testing.T) {
	s := profile()
	s.QueueGroups = s.DefaultQueue
	s.Outside = []device.OutsideGroup{{ID: "pin", Name: "Только правило"}, {ID: "off", Name: "Выключен", Disabled: true}}
	rows := queueRows(s, choice{Queue: []string{"extra", "work", "home"}})
	if len(rows[0]) != 2 || rows[0][0].id != "extra" || rows[0][1].id != "home" || len(rows[1]) != 2 || len(rows[2]) != 1 {
		t.Fatal(rows)
	}
	for _, i := range []int{1, 2} {
		for _, r := range rows[i] {
			if !r.locked {
				t.Fatal("editable:", r)
			}
		}
	}
	s.Groups = nil
	s.DefaultQueue = nil
	s.QueueGroups = []string{}
	rows = queueRows(s, choice{})
	if len(rows[0]) != 0 || len(rows[1]) != 1 || len(rows[2]) != 1 {
		t.Fatal(rows)
	}
}

func TestHomeDragAndReset(t *testing.T) {
	a := test.NewApp()
	defer a.Quit()
	w := a.NewWindow("MultiPassport")
	u := ui{a: a, w: w, root: t.TempDir(), active: &upstream{s: profile()}}
	slot := container.NewStack()
	scroll := container.NewVScroll(container.NewVBox(container.NewGridWrap(fyne.NewSize(100, 340), widget.NewLabel("")), slot))
	slot.Add(u.queue(scroll, slot))
	w.SetContent(scroll)
	w.Resize(fyne.NewSize(410, 460))
	w.Show()
	scroll.ScrollToBottom()
	check := func(order, disabled []string) {
		t.Helper()
		if scroll.Offset.Y <= 0 {
			t.Fatal("queue jumped to top")
		}
		all, err := readChoice(u.root)
		c := all[u.active.s.Revision]
		if err != nil || !slices.Equal(c.order(u.active.s), order) || !slices.Equal(c.Disabled, disabled) {
			t.Fatal(c, err)
		}
	}
	find := func() (grips []*grip, off *canvas.Text, reset *widget.Button) {
		t.Helper()
		for _, obj := range test.LaidOutObjects(slot) {
			switch o := obj.(type) {
			case *grip:
				grips = append(grips, o)
			case *canvas.Text:
				if o.Text == "Отключённые" {
					off = o
				}
			case *widget.Button:
				if o.Text == "Вернуть порядок сервера" {
					reset = o
				}
			}
		}
		if len(grips) != 3 || off == nil || reset == nil {
			t.Fatal("missing inline controls")
		}
		return
	}
	drop := func(g *grip, target fyne.CanvasObject) {
		pos := a.Driver().AbsolutePositionForObject(target).Add(fyne.NewPos(4, 4))
		g.Dragged(&fyne.DragEvent{PointEvent: fyne.PointEvent{AbsolutePosition: pos}})
		g.DragEnd()
	}
	grips, _, _ := find()
	drop(grips[1], grips[0])
	check([]string{"extra", "home"}, nil)
	grips, off, _ := find()
	drop(grips[1], off)
	check([]string{"extra", "home"}, []string{"home"})
	_, _, reset := find()
	test.Tap(reset)
	check([]string{"home", "extra"}, []string{"home"})
	grips, off, _ = find()
	u.active = &upstream{s: profile()}
	drop(grips[0], off)
	check([]string{"home", "extra"}, []string{"home"})
}

func TestHomeQueueMenu(t *testing.T) {
	a := test.NewApp()
	defer a.Quit()
	w := a.NewWindow("MultiPassport")
	u := ui{a: a, w: w, root: t.TempDir(), active: &upstream{s: profile()}}
	slot := container.NewStack()
	scroll := container.NewVScroll(slot)
	slot.Add(u.queue(scroll, slot))
	w.SetContent(scroll)
	w.Resize(fyne.NewSize(380, 600))
	w.Show()
	choose := func(name, action string, secondary bool) {
		t.Helper()
		for _, obj := range test.LaidOutObjects(slot) {
			switch o := obj.(type) {
			case *queueLabel:
				if secondary && o.Text == name {
					test.TapSecondary(o)
				}
			case *queueActions:
				if !secondary && o.AccessibilityLabel() == "Действия · "+name {
					test.Tap(o)
				}
			}
		}
		popup, ok := w.Canvas().Focused().(*widget.PopUpMenu)
		if !ok {
			t.Fatal("no menu for", name)
		}
		for _, item := range popup.Items {
			for _, obj := range test.LaidOutObjects(item) {
				if label, ok := obj.(*canvas.Text); ok && label.Text == action {
					test.Tap(item.(fyne.Tappable))
					return
				}
			}
		}
		t.Fatal("action missing:", action)
	}
	check := func(q, r, d []string) {
		t.Helper()
		all, err := readChoice(u.root)
		s := u.active.s
		rows := all[s.Revision].sections(s)
		if err != nil || !slices.Equal(rows[0], q) || !slices.Equal(rows[1], r) || !slices.Equal(rows[2], d) {
			t.Fatal(rows, err)
		}
	}
	const name = "Рабочая сеть"
	choose(name, "В конец очереди", true)
	choose(name, "Выше", false)
	check([]string{"home", "work", "extra"}, nil, nil)
	choose(name, "Временно отключить", false)
	check([]string{"home", "extra"}, nil, []string{"work"})
	choose(name, "Восстановить на прежнем месте", true)
	check([]string{"home", "work", "extra"}, nil, nil)
	choose(name, "Ниже", false)
	check([]string{"home", "extra", "work"}, nil, nil)
	choose(name, "Перенести в «Только для правил»", false)
	choose(name, "Временно отключить", true)
	choose(name, "Восстановить на прежнем месте", false)
	check([]string{"home", "extra"}, []string{"work"}, nil)
}

func TestPickerDisplaysSessionAddress(t *testing.T) {
	a := test.NewApp()
	defer a.Quit()
	w := a.NewWindow("MultiPassport")
	w.Resize(fyne.NewSize(440, 560))
	u := ui{a: a, w: w, root: t.TempDir(), page: "servers", active: &upstream{s: profile()}, p: &proxy{}, cancel: func() {}}
	for _, tc := range []struct{ addr, kind string }{
		{"192.168.1.10:8443", "Локальный"},
		{"203.0.113.11:9999", "Внешний"},
	} {
		if err := os.WriteFile(filepath.Join(u.root, "endpoint"), []byte(tc.addr), 0600); err != nil {
			t.Fatal(err)
		}
		u.active.c.Endpoint = tc.addr
		u.render()
		markup := test.RenderToMarkup(w.Canvas())
		for _, label := range []string{tc.kind, tc.addr, "Активен"} {
			if !strings.Contains(markup, label) {
				t.Fatalf("missing %s in server picker", label)
			}
		}
		if u.pathCancel != nil {
			t.Fatal("no standby addresses to probe")
		}
	}
}

func TestHomeServerRowOpensPicker(t *testing.T) {
	a := test.NewApp()
	defer a.Quit()
	w := a.NewWindow("MultiPassport")
	opened := 0
	row := serverLine("Сервер с очень длинным именем для маленького окна", "В локальной сети", func() { opened++ })
	w.SetContent(row)
	w.Resize(fyne.NewSize(330, 55))
	w.Show()
	if row.Size().Width > 330 {
		t.Fatal("wide card", row.Size())
	}
	for _, x := range []float32{60, 235, 310} {
		test.TapCanvas(w.Canvas(), a.Driver().AbsolutePositionForObject(row).Add(fyne.NewPos(x, 22)))
	}
	if opened != 3 {
		t.Fatal("server row is not clickable", opened)
	}
}
