PYTHON ?= $(shell command -v python3.11 || command -v python3)

.PHONY: check-source web test-web test-python test-server test-mobile test-macos server android check

check-source:
	$(PYTHON) -B -m unittest discover -s tools
	$(PYTHON) -B tools/check_source.py

web:
	npm --prefix web ci --no-audit --no-fund
	npm --prefix web run build

test-web: web
	npm --prefix web test

test-python:
	$(PYTHON) -B -m unittest discover -s deploy
	$(PYTHON) -B -m unittest discover -s tray

server: web
	go build -trimpath -o build/bin/ ./cmd/...
	$(PYTHON) -B tools/notices.py Linux --verify build/bin/server

test-server: server
	go test -race ./...
	go vet ./...
	build/bin/server -check -config deploy/server.example.json
	build/bin/server -check -config deploy/vpn.example.json

test-mobile:
	cd android/mobile && go test -race ./...

test-macos:
	cd macclient/capture && go test -race ./...
	./macclient/test.sh
	./macclient/build.sh

android:
	cd android && ./bind.sh && ./gradlew :app:testDebugUnitTest :app:lintDebug :app:assemblePilot
	$(PYTHON) -B tools/notices.py Android --verify android/app/build/outputs/apk/pilot/app-pilot.apk

.PHONY: package-macos package-android android-release
package-macos:
	./macclient/package.sh

package-android: android
	./android/gradlew -p android :app:lintPilot
	./android/package.sh pilot

android-release:
	cd android && ./bind.sh && ./gradlew :app:testDebugUnitTest :app:lintRelease :app:assembleRelease
	./android/package.sh release

check: test-web test-python test-server

ARCH ?= $(shell go env GOARCH)
.PHONY: deb
deb: web
	CGO_ENABLED=0 GOOS=linux GOARCH=$(ARCH) go build -buildvcs=false -trimpath -o build/$(ARCH)/ ./cmd/server ./cmd/mpctl ./cmd/mpclient ./cmd/gateway ./cmd/peerroute
	$(PYTHON) -B tools/notices.py Linux --verify build/$(ARCH)/server
	bash deploy/build-deb.sh $(ARCH)

# Prepare only unsigned, local files. Neither this target nor the tests use GitHub credentials.
.PHONY: release
release:
	@set -eu; \
	: "$${TAG:?set TAG}" "$${REPO:?set REPO}" "$${PUBLIC_KEY:?set PUBLIC_KEY}"; \
	export DEB_VERSION=$$($(PYTHON) -B tools/release.py version "$$TAG"); \
	test -n "$$DEB_VERSION"; \
	for arch in amd64 arm64; do $(MAKE) deb ARCH=$$arch; done; \
	$(PYTHON) -B tools/release.py prepare "$$TAG" --repo "$$REPO" --public-key "$$PUBLIC_KEY"
