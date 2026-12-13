# wssh: build, test, lint and release artifacts for all three Go modules and
# the Rust PAM crate.

GO        ?= go
CARGO     ?= cargo
VERSION   ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
RELEASE_BASE_URL ?= https://github.com/lomaster1/wssh/releases/download

GO_PKGS   := ./shared/... ./server/... ./client/...
DIST      := dist
BIN       := bin

SERVER_LDFLAGS := -s -w -X main.version=$(VERSION)
CLIENT_LDFLAGS := -s -w -X main.version=$(VERSION) -X main.releaseBaseURL=$(RELEASE_BASE_URL)
GOBUILD        := CGO_ENABLED=0 $(GO) build -trimpath

SERVER_ARCHES := amd64 arm64
CLIENT_TARGETS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64

SHELL_SCRIPTS := server/deploy/install.sh server/deploy/render-install.sh \
                 .github/scripts/check-deps.sh test/pam-proto/*.sh \
                 test/integration/*.sh server/pam/build-release.sh

.PHONY: all build test lint fmt dist clean clean-dist check-deps pam-proto \
        go-test rust-test go-lint rust-lint shell-lint

all: lint test build

## build: native binaries into bin/
build:
	@mkdir -p $(BIN)
	$(GOBUILD) -ldflags '$(SERVER_LDFLAGS)' -o $(BIN)/wallet-verify ./server/cmd/wallet-verify
	$(GOBUILD) -ldflags '$(CLIENT_LDFLAGS)' -o $(BIN)/wssh ./client/cmd/wssh
	cd server/pam && $(CARGO) build --release

## test: Go and Rust unit tests (fuzz seed corpora run as unit tests)
test: go-test rust-test

go-test:
	$(GO) test $(GO_PKGS)

rust-test:
	cd server/pam && $(CARGO) test

## lint: gofmt, go vet, staticcheck, dependency allowlist, shellcheck, rustfmt, clippy
lint: go-lint shell-lint rust-lint check-deps

go-lint:
	@out=$$(gofmt -l shared server client); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi
	$(GO) vet $(GO_PKGS)
	staticcheck $(GO_PKGS)

shell-lint:
	shellcheck $(SHELL_SCRIPTS)

rust-lint:
	cd server/pam && $(CARGO) fmt --check
	cd server/pam && $(CARGO) clippy --all-targets -- -D warnings

check-deps:
	.github/scripts/check-deps.sh

fmt:
	gofmt -w shared server client
	cd server/pam && $(CARGO) fmt

## dist: release artifacts in dist/ (SPEC 10, stage 0)
##   wallet-verify-linux-{amd64,arm64}, wssh-{linux,darwin}-{amd64,arm64},
##   pam_wssh-linux-{amd64,arm64}.so (built in Docker against glibc 2.35),
##   install.sh with embedded version, sums and tmpfiles snippet, SHA256SUMS.
dist: clean-dist
	@mkdir -p $(DIST)
	@set -e; for arch in $(SERVER_ARCHES); do \
		echo "build wallet-verify linux/$$arch"; \
		GOOS=linux GOARCH=$$arch $(GOBUILD) -ldflags '$(SERVER_LDFLAGS)' \
			-o $(DIST)/wallet-verify-linux-$$arch ./server/cmd/wallet-verify; \
	done
	@set -e; for t in $(CLIENT_TARGETS); do \
		os=$${t%/*}; arch=$${t#*/}; \
		echo "build wssh $$os/$$arch"; \
		GOOS=$$os GOARCH=$$arch $(GOBUILD) -ldflags '$(CLIENT_LDFLAGS)' \
			-o $(DIST)/wssh-$$os-$$arch ./client/cmd/wssh; \
	done
	@# Release binaries must never contain the test signer.
	@set -e; for f in $(DIST)/wssh-*; do \
		if $(GO) version -m $$f | grep -q 'devsigner'; then echo "$$f was built with devsigner" >&2; exit 1; fi; \
	done
	server/pam/build-release.sh $(DIST) $(SERVER_ARCHES)
	server/deploy/render-install.sh '$(VERSION)' $(DIST) $(DIST)/install.sh '$(RELEASE_BASE_URL)'
	cd $(DIST) && sha256sum wallet-verify-* wssh-* pam_wssh-* install.sh > SHA256SUMS
	@cat $(DIST)/SHA256SUMS

## integration: end-to-end tests (both flows): sshd set up by install.sh in Docker
integration:
	GO=$(GO) test/integration/run.sh

## pam-proto: stage 0 PAM prototype check against real sshd (needs Docker)
pam-proto:
	test/pam-proto/run.sh

clean-dist:
	rm -rf $(DIST)

clean: clean-dist
	rm -rf $(BIN)
	cd server/pam && $(CARGO) clean
