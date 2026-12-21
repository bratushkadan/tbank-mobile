GO ?= go
DIST ?= dist
PLATFORMS := darwin/amd64 darwin/arm64 linux/amd64 linux/arm64
LDFLAGS := -s -w

.PHONY: build test vet release clean

build:
	mkdir -p $(DIST)
	$(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(DIST)/tbank ./cmd/tbank

test:
	$(GO) test -race ./...

vet:
	$(GO) vet ./...

release:
	rm -rf $(DIST)
	mkdir -p $(DIST)
	set -eu; \
	for platform in $(PLATFORMS); do \
		os=$${platform%/*}; \
		arch=$${platform#*/}; \
		name=tbank-$$os-$$arch; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(DIST)/$$name ./cmd/tbank; \
		tar -czf $(DIST)/$$name.tar.gz -C $(DIST) $$name; \
		rm $(DIST)/$$name; \
	done; \
	cd $(DIST); \
	if command -v shasum >/dev/null 2>&1; then \
		shasum -a 256 *.tar.gz > checksums.txt; \
	else \
		sha256sum *.tar.gz > checksums.txt; \
	fi

clean:
	rm -rf $(DIST)
