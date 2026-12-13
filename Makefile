VERSION ?= $(shell sed -n '1p' VERSION)
LDFLAGS ?= -X github.com/ifloppy/chat-with-cli/internal/version.Value=$(VERSION)

.PHONY: build test check version web-assets

build:
	@# Keep a single update target, as in the workstation installer.
	@if [ -L cwc ]; then test "$$(readlink cwc)" = chat-with-cli; else test ! -e cwc; fi || \
		{ echo "Refusing to overwrite an unrelated cwc" >&2; exit 1; }
	go build -ldflags "$(LDFLAGS)" -o chat-with-cli ./cmd/chat-with-cli
	@test -L cwc || ln -s chat-with-cli cwc
	@printf 'Run ./cwc to open the dashboard.\n'

web-assets:
	npm ci --ignore-scripts --prefix web
	npm run --prefix web build

test:
	go test ./...

check: test
	go vet ./...
	git diff --check

version:
	@printf '%s\n' "$(VERSION)"
