//go:build windows && cgo

package main

/*
#cgo windows LDFLAGS: -lmfuuid -lole32
int mpCamera(int index);
*/
import "C"
import (
	"bytes"
	"context"
	"errors"
	"image"
	"os"
	"os/exec"
	"strconv"
)

func init() {
	if len(os.Args) == 3 && os.Args[1] == "--camera" {
		index, err := strconv.Atoi(os.Args[2])
		if err != nil || index < -1 || index >= 64 {
			os.Exit(1)
		}
		os.Exit(int(C.mpCamera(C.int(index))))
	}
	listCameras = func(ctx context.Context) ([]string, error) {
		path, err := os.Executable()
		if err != nil {
			return nil, err
		}
		out, err := exec.CommandContext(ctx, path, "--camera", "-1").Output()
		if err != nil {
			return nil, errors.New("Windows не вернула список камер. Проверьте компоненты мультимедиа или выберите файл.")
		}
		return readCameras(bytes.NewReader(out))
	}
	capture = func(ctx context.Context, index int, fn func(image.Image) bool) error {
		path, err := os.Executable()
		if err != nil {
			return err
		}
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		cmd := exec.CommandContext(ctx, path, "--camera", strconv.Itoa(index))
		r, err := cmd.StdoutPipe()
		if err != nil {
			return err
		}
		if err = cmd.Start(); err != nil {
			return err
		}
		defer func() { cancel(); r.Close(); cmd.Wait() }()
		for ctx.Err() == nil {
			frame, err := readFrame(r)
			if err != nil {
				return errors.New("Камера недоступна. Проверьте разрешение для классических приложений в настройках камеры Windows или выберите файл.")
			}
			if !fn(frame) {
				return nil
			}
		}
		return ctx.Err()
	}
}
