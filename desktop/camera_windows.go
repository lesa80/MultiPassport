//go:build windows && cgo

package main

/*
#cgo windows LDFLAGS: -lmfuuid -lole32
int mpCamera(void);
*/
import "C"
import (
	"context"
	"errors"
	"image"
	"os"
	"os/exec"
)

func init() {
	if len(os.Args) == 2 && os.Args[1] == "--camera" {
		os.Exit(int(C.mpCamera()))
	}
	capture = func(ctx context.Context, fn func(image.Image) bool) error {
		path, err := os.Executable()
		if err != nil {
			return err
		}
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		cmd := exec.CommandContext(ctx, path, "--camera")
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
