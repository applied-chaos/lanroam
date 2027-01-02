BORINGTUN = wg/target/release/libboringtun.a

# CARGO_TARGET (for example x86_64-apple-darwin) cross-builds the library and copies it to $(BORINGTUN).
.PHONY: boringtun
boringtun: $(BORINGTUN)

$(BORINGTUN): wg/Cargo.toml wg/Cargo.lock
	MACOSX_DEPLOYMENT_TARGET=15.0 cargo build --release --locked --manifest-path wg/Cargo.toml -p boringtun $(if $(CARGO_TARGET),--target $(CARGO_TARGET))
	$(if $(CARGO_TARGET),mkdir -p $(dir $@) && cp wg/target/$(CARGO_TARGET)/release/libboringtun.a $@)

# Local gate. CI runs these targets in separate jobs. Add a check by appending its target to CHECKS.
GOLANGCI_LINT_VERSION = v2.16.0
GOLANGCI_LINT_BIN = .tools/golangci-lint-$(GOLANGCI_LINT_VERSION)
SHELLCHECK_VERSION = v0.12.0
SHELLCHECK_BIN = .tools/shellcheck-$(SHELLCHECK_VERSION)

CHECKS = tidy-check vet lint comment-lint shellcheck test-scripts test private-refs desktop-check-if-changed
FAST_CHECKS = tidy-check vet lint comment-lint shellcheck

# boringtun is darwin-only (cgo), so Linux skips the Rust build.
NEEDS_BORINGTUN = $(if $(filter Darwin,$(shell uname -s)),$(BORINGTUN))

.NOTPARALLEL:
.PHONY: check check-fast tidy-check vet vet-freebsd lint comment-lint shellcheck test-scripts test private-refs desktop-check desktop-check-if-changed hooks $(CHECKS)

check: $(NEEDS_BORINGTUN) $(CHECKS)

check-fast: $(NEEDS_BORINGTUN) $(FAST_CHECKS)

tidy-check:
	go mod tidy -diff

# CI clears this on all but one test leg: the cross-vet does not depend on the host.
VET_CROSS = vet-freebsd

vet: $(NEEDS_BORINGTUN) $(VET_CROSS)
	go vet ./...

vet-freebsd:
	GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go vet ./cmd/lanroam-bridge ./internal/...
	GOOS=freebsd GOARCH=arm64 CGO_ENABLED=0 go vet ./cmd/lanroam-bridge ./internal/...

comment-lint:
	scripts/comment-lint.sh

$(SHELLCHECK_BIN):
	scripts/fetch-shellcheck.sh $(SHELLCHECK_VERSION) $@

# Every tracked file with a shell's shebang, whatever its name.
shellcheck: $(SHELLCHECK_BIN)
	git grep -lE '^#!.*sh( |$$)' | xargs $(SHELLCHECK_BIN)

test-scripts:
	sh scripts/comment-lint.test.sh
	sh scripts/go-latest.test.sh
	sh scripts/image-tags.test.sh
	sh scripts/diagnose-test.sh
	sh scripts/linux-postinst.test.sh
	sh scripts/opnsense-plugin.test.sh
	sh scripts/macos-sign.test.sh
	sh scripts/workflow-pins.test.sh
	scripts/secret-env.test.sh
	scripts/desktop-build.test.sh
	sh scripts/checksums.test.sh
	scripts/updater-manifest.test.sh
	bash scripts/rerun-stalled-macos.test.sh

# The host is Linux in the CI lint job; the other systems' files are linted from there too. Without cgo, the macOS files
# that use it are left out.
$(GOLANGCI_LINT_BIN):
	GOBIN=$(CURDIR)/.tools go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)
	mv .tools/golangci-lint $@

lint: $(NEEDS_BORINGTUN) $(GOLANGCI_LINT_BIN)
	GOOS=linux $(GOLANGCI_LINT_BIN) run
	GOOS=windows $(GOLANGCI_LINT_BIN) run
	GOOS=darwin CGO_ENABLED=0 $(GOLANGCI_LINT_BIN) run
	GOOS=freebsd $(GOLANGCI_LINT_BIN) run ./cmd/lanroam-bridge/... ./internal/bridge/...

test: $(NEEDS_BORINGTUN)
	go test -race ./...

# PRIVATE_REFS_ARGS=-g limits the scan to generic patterns.
BASE ?= develop
private-refs:
	scripts/private-refs.test.sh
	scripts/private-refs.sh $(PRIVATE_REFS_ARGS) $(BASE) HEAD

# Playwright is left to CI.
desktop-check:
	cd desktop && cargo fmt --check && cargo clippy --all-targets --locked -- -D warnings && cargo test --locked

desktop-check-if-changed:
	@if scripts/desktop-changed.sh; then $(MAKE) desktop-check; else echo "desktop/ unchanged, skipping desktop-check"; fi

hooks:
	git config core.hooksPath .githooks
