// Package clientupdate checks public GitHub release metadata without pairing,
// downloading assets, or transmitting device identifiers.
package clientupdate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"time"
)

// Set by the client build. An empty slug disables the request before publication.
var repository string

type Result struct {
	Message string `json:"message"`
	URL     string `json:"url,omitempty"`
}

type release struct {
	Tag        string `json:"tag_name"`
	Draft      bool   `json:"draft"`
	Prerelease bool   `json:"prerelease"`
	Assets     []struct {
		Name  string `json:"name"`
		State string `json:"state"`
		Size  int64  `json:"size"`
	} `json:"assets"`
}

var slug = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9-]*/[a-zA-Z0-9_][a-zA-Z0-9_.-]*$`)
var windowsTag = regexp.MustCompile(`^windows-v([0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6})-([1-9][0-9]{0,9})$`)
var tagName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.+-]{0,127}$`)
var assetName = regexp.MustCompile(`^MultiPassport-([0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6})(-pilot\.|-)([1-9][0-9]{0,9})-(macOS-arm64-(?:signed|preview)\.pkg|Android-arm64\.apk)$`)

type candidate struct {
	version, tag string
	build        int
	migration    bool
}

func (best *candidate) consider(r release, channel string) {
	if channel == "windows-preview" {
		match := windowsTag.FindStringSubmatch(r.Tag)
		if match == nil || r.Draft {
			return
		}
		build, err := strconv.Atoi(match[2])
		if err != nil || build > 2100000000 || build <= best.build {
			return
		}
		for _, a := range r.Assets {
			if a.Name == "MultiPassport.exe" && a.State == "uploaded" && a.Size > 0 {
				*best = candidate{match[1], r.Tag, build, false}
				return
			}
		}
		return
	}
	if r.Draft || r.Prerelease && channel != "android-pilot" && channel != "macos-preview" || !tagName.MatchString(r.Tag) {
		return
	}
	for _, asset := range r.Assets {
		if asset.State != "uploaded" || asset.Size <= 0 {
			continue
		}
		match := assetName.FindStringSubmatch(asset.Name)
		if match == nil {
			continue
		}
		pilot := match[2] == "-pilot."
		preview := match[4] == "macOS-arm64-preview.pkg"
		mac := preview || match[4] == "macOS-arm64-signed.pkg"
		if preview && (channel != "macos-preview" || !r.Prerelease) {
			continue
		}
		if (channel == "macos" || channel == "macos-preview") != mac || pilot && channel != "android-pilot" {
			continue
		}
		build, err := strconv.Atoi(match[3])
		if err != nil || build > 2100000000 || build <= best.build {
			continue
		}
		*best = candidate{match[1], r.Tag, build, !pilot && channel == "android-pilot"}
	}
}

func Check(channel string, installed int) Result {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	result, err := check(ctx, client, repository, channel, installed)
	if err != nil {
		return Result{Message: "Не удалось проверить обновления на GitHub. Повторите позже."}
	}
	return result
}

func check(ctx context.Context, client *http.Client, repo, channel string, installed int) (Result, error) {
	if repo == "" {
		return Result{Message: "Проверка станет доступна в сборке с адресом GitHub Releases."}, nil
	}
	if !slug.MatchString(repo) || installed < 1 || (channel != "windows-preview" && channel != "macos" && channel != "macos-preview" && channel != "android" && channel != "android-pilot") {
		return Result{}, errors.New("invalid update configuration")
	}
	var best candidate
	for page := 1; page <= 5; page++ {
		url := fmt.Sprintf("https://api.github.com/repos/%s/releases?per_page=50&page=%d", repo, page)
		req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
		if err != nil {
			return Result{}, err
		}
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("User-Agent", "MultiPassport-Update")
		resp, err := client.Do(req)
		if err != nil {
			return Result{}, err
		}
		const limit = 4 << 20
		data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		resp.Body.Close()
		if resp.StatusCode == 429 || resp.StatusCode == 403 && resp.Header.Get("X-RateLimit-Remaining") == "0" {
			return Result{Message: "GitHub временно ограничил запросы. Повторите позже."}, nil
		}
		var rows []release
		if err != nil || resp.StatusCode != http.StatusOK || len(data) > limit || json.Unmarshal(data, &rows) != nil || rows == nil {
			return Result{}, errors.New("invalid release list")
		}
		for _, r := range rows {
			best.consider(r, channel)
		}
		if len(rows) < 50 {
			break
		}
		if page == 5 {
			return Result{}, errors.New("incomplete release list")
		}
	}
	switch {
	case best.build == 0:
		return Result{Message: "На GitHub пока нет подходящих выпусков для этого клиента."}, nil
	case best.build < installed:
		return Result{Message: "Установленная сборка новее опубликованной."}, nil
	case best.build == installed:
		return Result{Message: "Установлена последняя доступная сборка."}, nil
	}
	message := fmt.Sprintf("Доступна версия %s · сборка %d.", best.version, best.build)
	if best.migration {
		message += " Подпись стабильной версии может отличаться от пилотной. Сохраните доступ к серверу для повторной привязки."
	}
	return Result{Message: message, URL: "https://github.com/" + repo + "/releases/tag/" + best.tag}, nil
}
