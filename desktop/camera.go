package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"
	"image"
	"io"
	"time"
)

type captureFunc func(context.Context, func(image.Image) bool) error

var capture captureFunc

func (u *ui) stopCamera() {
	if u.cameraCancel != nil {
		u.cameraCancel()
		u.cameraCancel = nil
	}
}
func (u *ui) scan() {
	if u.busy || u.cancel != nil || u.cameraCancel != nil {
		return
	}
	if capture == nil {
		dialog.ShowInformation("Камера", "В этой сборке доступен импорт QR-кода из файла.", u.w)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	u.cameraCancel = cancel
	preview := canvas.NewImageFromImage(image.NewGray(image.Rect(0, 0, 4, 3)))
	preview.SetMinSize(fyne.NewSize(300, 222))
	preview.FillMode = canvas.ImageFillContain
	hint := widget.NewLabel("Поместите QR-код в кадр")
	box := dialog.NewCustom("Сканировать QR-код", "Отмена", container.NewVBox(preview, hint), u.w)
	u.cameraBox = box
	box.SetOnClosed(func() {
		cancel()
		if u.cameraBox == box {
			u.cameraBox = nil
			u.cameraCancel = nil
		}
	})
	box.Show()
	go func() {
		var code string
		defer cancel()
		err := capture(ctx, func(im image.Image) bool {
			if ctx.Err() != nil {
				return false
			}
			fyne.DoAndWait(func() {
				if ctx.Err() == nil {
					preview.Image = im
					preview.Refresh()
				}
			})
			code, _ = decodeFrame(im)
			return code == ""
		})
		if ctx.Err() == context.Canceled {
			return
		}
		if ctx.Err() == context.DeadlineExceeded {
			err = errors.New("Время сканирования истекло. Повторите попытку или выберите изображение.")
		}
		if err == nil && code == "" {
			err = errors.New("Камера завершила захват. Попробуйте ещё раз.")
		}
		fyne.DoAndWait(func() {
			if u.cameraBox != box || ctx.Err() == context.Canceled {
				return
			}
			box.Hide()
			if err != nil {
				dialog.ShowError(err, u.w)
				return
			}
			u.pair(code)
		})
	}()
}

func readFrame(r io.Reader) (image.Image, error) {
	var dims [2]uint32
	if err := binary.Read(r, binary.LittleEndian, &dims); err != nil {
		return nil, err
	}
	w, h := int(dims[0]), int(dims[1])
	if w <= 0 || h <= 0 || w > 4096 || h > 4096 || w*h > 10000000 {
		return nil, errors.New("Недопустимый размер кадра")
	}
	im := image.NewGray(image.Rect(0, 0, w, h))
	_, err := io.ReadFull(r, im.Pix)
	return im, err
}
