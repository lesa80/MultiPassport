package main

import (
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/dialog"
	"multipassport.local/v2/internal/clientupdate"
	"net/url"
	"strconv"
)

const previewBuild = 8

func previewName() string { return "Preview " + strconv.Itoa(previewBuild) }

func (u *ui) updates() {
	if u.checking {
		return
	}
	u.checking = true
	u.w.Show()
	d := dialog.NewInformation("Обновления", "Проверяем GitHub Releases…", u.w)
	d.Show()
	go func() {
		r := clientupdate.Check("windows-preview", previewBuild)
		fyne.Do(func() {
			u.checking = false
			d.Hide()
			if r.URL == "" {
				dialog.ShowInformation("Обновления", r.Message, u.w)
				return
			}
			box := dialog.NewConfirm("Обновления", r.Message, func(ok bool) {
				if ok {
					if uri, e := url.Parse(r.URL); e == nil {
						u.a.OpenURL(uri)
					}
				}
			}, u.w)
			box.SetConfirmText("Открыть выпуск")
			box.SetDismissText("Позже")
			box.Show()
		})
	}()
}
