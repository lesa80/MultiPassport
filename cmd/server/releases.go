package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"strings"
	"time"
)

const releaseLib = "/usr/lib/multipassport/"

type releaseRequest struct {
	Action string `json:"action"`
	Tag    string `json:"tag,omitempty"`
}

// Local previews can opt into the installed release's updater only when
// built for that exact package. Regular standalone builds remain independent.
var localPackageBase string

func packageVersion() string {
	exe, err := os.Executable()
	if err != nil || (exe != releaseLib+"server" && localPackageBase == "") {
		return ""
	}
	data, err := os.ReadFile(releaseLib + "package-version")
	if err != nil {
		return ""
	}
	base := strings.TrimSpace(string(data))
	version := strings.Replace(base, "~rc", "-rc.", 1)
	if release, local, ok := strings.Cut(version, "+local"); ok {
		return release + " · локальная сборка " + local
	}
	if exe != releaseLib+"server" {
		if base != localPackageBase {
			return ""
		}
		return version + " · локальная сборка"
	}
	return version
}

func releaseCommand(ctx context.Context, q releaseRequest, apply bool) (json.RawMessage, error) {
	args := []string{"-IB", releaseLib + "release_update.py", q.Action}
	switch q.Action {
	case "start":
		if !apply || !strings.HasPrefix(q.Tag, "v") || len(q.Tag) > 50 {
			return nil, errors.New("подтвердите выбранную версию")
		}
		args = append(args, q.Tag)
	case "check", "status":
		if apply || q.Tag != "" {
			return nil, errors.New("некорректная проверка")
		}
	default:
		return nil, errors.New("неизвестное действие обновления")
	}
	if packageVersion() == "" {
		return nil, errors.New("обновление доступно для установленного DEB")
	}
	ctx, cancel := context.WithTimeout(ctx, 18*time.Second)
	defer cancel()
	data, err := exec.CommandContext(ctx, "/usr/bin/python3", args...).Output()
	if err != nil || !json.Valid(data) {
		return nil, errors.New("не удалось выполнить запрос. Проверьте состояние службы обновления и доступ к GitHub")
	}
	return data, nil
}

func checkReleases(ctx context.Context) {
	if packageVersion() == "" {
		return
	}
	timer := time.NewTimer(20 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			_, _ = releaseCommand(ctx, releaseRequest{Action: "check"}, false)
			timer.Reset(12 * time.Hour)
		}
	}
}
