VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo v0.1.0-dev)
COMMIT  ?= $(shell git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
PKG     := github.com/ArgonHC/rhenium-mail-gateway/internal/buildinfo
LDFLAGS := -s -w -X $(PKG).Version=$(VERSION) -X $(PKG).Commit=$(COMMIT) -X $(PKG).Date=$(DATE)
GOFLAGS := -trimpath
export CGO_ENABLED=0

.PHONY: build test race vet fmt check jscheck dev-test release clean

build:
	go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o rhenium ./cmd/rhenium

test:
	go test -count=1 ./...

race:
	CGO_ENABLED=1 go test -race -count=1 ./...

vet:
	go vet ./...

fmt:
	gofmt -w cmd internal web

check: vet
	@test -z "$$(gofmt -l cmd internal web)" || (echo "gofmt needed:"; gofmt -l cmd internal web; exit 1)
	go test -count=1 ./...

# Syntax check of the web UI modules (needs Node.js).
jscheck:
	@node --check web/theme.js
	@t=$$(mktemp -d); for f in web/js/*.js web/js/pages/*.js; do cp "$$f" "$$t/m.mjs"; node --check "$$t/m.mjs" || { echo "in $$f"; rm -rf "$$t"; exit 1; }; done; rm -rf "$$t"; echo "web UI modules: syntax ok"

# Offline development: tests against the system SQLite library through a
# cgo driver instead of modernc.org/sqlite (see CONTRIBUTING.md).
dev-test:
	CGO_ENABLED=1 go test -tags rhenium_devsqlite -count=1 ./...

# Release archives for linux/amd64 and linux/arm64 in dist/, with SHA256SUMS.
release: clean
	@mkdir -p dist
	@for arch in amd64 arm64; do \
	  d=dist/rhenium-$(VERSION)-linux-$$arch; mkdir -p $$d; \
	  GOOS=linux GOARCH=$$arch go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $$d/rhenium ./cmd/rhenium || exit 1; \
	  cp deploy/systemd/rhenium.service deploy/systemd/10-privileged-ports.conf deploy/config/rhenium.example.yaml $$d/; \
	  cp deploy/apparmor/rhenium.apparmor deploy/firewalld/rhenium.xml $$d/; cp deploy/ufw/rhenium $$d/rhenium.ufw; \
	  cp scripts/install.sh scripts/update.sh scripts/uninstall.sh LICENSE NOTICE README.md CHANGELOG.md $$d/; \
	  cp docs/INSTALL.md docs/HARDENING.md docs/API.md $$d/; \
	  tar -C dist --owner=0 --group=0 --numeric-owner -czf dist/rhenium-$(VERSION)-linux-$$arch.tar.gz rhenium-$(VERSION)-linux-$$arch; \
	  rm -rf $$d; \
	done
	@cd dist && sha256sum *.tar.gz > SHA256SUMS && cat SHA256SUMS

clean:
	rm -rf dist rhenium
