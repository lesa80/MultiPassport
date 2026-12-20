package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"
	"image"
	"io"
	"strings"
	"time"
	"unicode/utf16"
)

type captureFunc func(context.Context, int, func(image.Image) bool) error

var listCameras func(context.Context) ([]string, error)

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
	if capture == nil || listCameras == nil {
		dialog.ShowInformation("Камера", "В этой сборке доступен импорт QR-кода из файла.", u.w)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	u.cameraCancel = cancel
	preview := canvas.NewImageFromImage(image.NewGray(image.Rect(0, 0, 4, 3)))
	preview.SetMinSize(fyne.NewSize(300, 222))
	preview.FillMode = canvas.ImageFillContain
	hint := note("Поиск камеры…")
	next := widget.NewButton("Сменить камеру", nil)
	next.Hide()
	box := dialog.NewCustom("Сканировать QR-код", "Отмена", container.NewVBox(preview, hint, next), u.w)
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
		defer cancel()
		names, err := listCameras(ctx)
		var code string
		if err == nil {
			code, err = scanCameras(ctx, names, capture, func(index int, change context.CancelFunc) {
				fyne.DoAndWait(func() {
					if ctx.Err() != nil || u.cameraBox != box {
						return
					}
					preview.Image = image.NewGray(image.Rect(0, 0, 4, 3))
					preview.Refresh()
					hint.SetText(names[index] + " · наведите на QR-код")
					if len(names) > 1 {
						next.OnTapped = func() { next.Disable(); change() }
						next.Enable()
						next.Show()
						box.Resize(box.MinSize())
					}
				})
			}, func(im image.Image) {
				fyne.DoAndWait(func() {
					if ctx.Err() == nil && u.cameraBox == box {
						preview.Image = im
						preview.Refresh()
					}
				})
			})
		}
		if ctx.Err() == context.Canceled {
			return
		}
		if ctx.Err() == context.DeadlineExceeded {
			err = errors.New("Время сканирования истекло. Повторите попытку или выберите изображение.")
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

func readCameras(r io.Reader) ([]string, error) {
	var count uint32
	if err := binary.Read(r, binary.LittleEndian, &count); err != nil || count > 64 {
		return nil, errors.New("Некорректный список камер")
	}
	names := make([]string, count)
	for i := range names {
		var n uint32
		if err := binary.Read(r, binary.LittleEndian, &n); err != nil || n > 255 {
			return nil, errors.New("Некорректное имя камеры")
		}
		raw := make([]uint16, n)
		if err := binary.Read(r, binary.LittleEndian, raw); err != nil {
			return nil, err
		}
		name := strings.Join(strings.Fields(string(utf16.Decode(raw))), " ")
		if name == "" {
			name = fmt.Sprintf("Камера %d", i+1)
		}
		if chars := []rune(name); len(chars) > 32 {
			name = string(chars[:31]) + "…"
		}
		names[i] = name
	}
	return names, nil
}

func preferredCamera(names []string) int {
	for i, name := range names {
		infrared := false
		for _, part := range strings.Fields(strings.ToLower(name)) {
			switch part {
			case "ir", "infrared", "ик", "инфракрасная":
				infrared = true
			}
		}
		if !infrared {
			return i
		}
	}
	return 0
}

// Each attempt owns a separate child. Wait for it to exit before opening
// another source. Manual switches share the original scan deadline.
func scanCameras(ctx context.Context, names []string, take captureFunc, selecting func(int, context.CancelFunc), show func(image.Image)) (string, error) {
	if len(names) == 0 {
		return "", errors.New("Windows не нашла камеру. Подключите камеру или выберите файл.")
	}
	index := preferredCamera(names)
	var err error
	for failed := 0; failed < len(names) && ctx.Err() == nil; index = (index + 1) % len(names) {
		manual, switchCamera := context.WithCancel(ctx)
		attempt, stop := context.WithCancel(manual)
		selecting(index, switchCamera)
		timer := time.AfterFunc(8*time.Second, stop)
		var code string
		err = take(attempt, index, func(im image.Image) bool {
			timer.Stop()
			if attempt.Err() != nil {
				return false
			}
			show(im)
			code, _ = decodeFrame(im)
			return code == ""
		})
		timer.Stop()
		switched := manual.Err() != nil
		stop()
		switchCamera()
		if switched {
			failed = 0
			continue
		}
		if code != "" {
			return code, nil
		}
		failed++
	}
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if err == nil || errors.Is(err, context.Canceled) {
		err = errors.New("Нет изображения с камеры. Закройте другие приложения с камерой или выберите файл.")
	}
	return "", err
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
