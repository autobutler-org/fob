ifeq ($(filter oneshell,$(.FEATURES)),)
$(error this Makefile needs GNU Make 3.82 or newer. On macOS, run `brew install make`, then use `gmake`)
endif

SHELL := /usr/bin/env
.SHELLFLAGS = bash -e -o pipefail -c
.DEFAULT_GOAL := help
.NOTPARALLEL:
.SILENT: # use set -v to print commands executed
.ONESHELL:

ifndef VERBOSE
MAKEFLAGS += --no-print-directory
endif

ifneq (,$(wildcard ./.env))
    include .env
    export
endif

# The Go version is pinned once, on the go line of go.mod.
GO_VERSION := $(shell awk '$$1 == "go" { print $$2; exit }' go.mod)
export GOTOOLCHAIN := go$(GO_VERSION)+auto
export GOPROXY ?= https://proxy.golang.org,direct
GO := $(shell command -v go)

ifneq ($(filter-out help,$(or $(MAKECMDGOALS),help)),)
ifeq ($(GO),)
$(error go is not on PATH. Install Go from https://go.dev/dl (any Go 1.21 or newer downloads the pinned go$(GO_VERSION) toolchain), then run `make setup`)
endif
endif

MAIN ?= ./cmd/fob
EXE ?= ./build/fob
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(DATE)
GOLINT_ARGS ?= --config .golangci.yml

# The development Postgres from compose.yaml. CI runs the same user, password and
# database as a service container, so this URL reaches both.
POSTGRES_PORT ?= 5432
export POSTGRES_PORT
TEST_DATABASE_URL ?= postgres://fob:fob@127.0.0.1:$(POSTGRES_PORT)/fob?sslmode=disable

# Rejected in a pull request's title, description, and commit messages.
ATTRIBUTION_PATTERN := generated (with|by) \[?claude|co-authored-by:.*(claude|anthropic)|claude\.ai/code/session_

##@ Development Environment

.PHONY: setup
setup: ## Download modules and build the dev tools pinned in go.mod
	$(GO) mod download
	$(GO) build tool
	echo "Ready. Run \`make help\` to see the targets."

.PHONY: serve/postgres
serve/postgres: ## Start the development Postgres from compose.yaml in the background (stop: make clean/postgres)
	if ! docker info >/dev/null 2>&1; then
		echo "Docker is not running. Start Docker Desktop (or the docker daemon), then run \`make serve/postgres\` again."
		exit 1
	fi
	docker compose up --detach --wait postgres
	echo "Postgres is up on 127.0.0.1:$(POSTGRES_PORT). Run \`make test/db\`, or export FOB_DATABASE_URL='$(TEST_DATABASE_URL)'."

.PHONY: clean/postgres
clean/postgres: ## Stop the development Postgres and keep its data
	docker compose down

##@ Build

.PHONY: build
build: ## Build a static ./build/fob with the version stamped in
	mkdir -p ./build
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(EXE) $(MAIN)

RELEASE_TARGETS := linux/amd64 linux/arm64 darwin/arm64

.PHONY: build/all
build/all: ## Build a static binary for every release target into ./build
	mkdir -p ./build
	for target in $(RELEASE_TARGETS); do
		CGO_ENABLED=0 GOOS=$${target%/*} GOARCH=$${target#*/} \
			$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o "./build/fob-$${target%/*}-$${target#*/}" $(MAIN)
	done

IMAGE ?= fob:$(VERSION)
ARCH ?= $(shell $(GO) env GOARCH)

.PHONY: build/image
build/image: ## Build the container image for one architecture (IMAGE=name ARCH=arm64)
	mkdir -p ./build
	CGO_ENABLED=0 GOOS=linux GOARCH=$(ARCH) $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o "./build/fob-linux-$(ARCH)" $(MAIN)
	docker build --quiet --platform "linux/$(ARCH)" --tag "$(IMAGE)" . >/dev/null
	echo "Built $(IMAGE)."

RELEASE_DIR ?= $(CURDIR)/build/release

.PHONY: release/files
release/files: ## Write the files of a release into ./build/release, with their checksums
	rm -rf '$(RELEASE_DIR)'
	mkdir -p '$(RELEASE_DIR)'
	$(MAKE) build/all RELEASE_TARGETS='$(RELEASE_TARGETS)' VERSION='$(VERSION)'
	for target in $(RELEASE_TARGETS); do
		cp "./build/fob-$${target%/*}-$${target#*/}" '$(RELEASE_DIR)/'
	done
	tar -czf '$(RELEASE_DIR)/fob-packaging.tar.gz' packaging/systemd/*.service packaging/monitoring
	cd '$(RELEASE_DIR)'
	openssl dgst -sha256 -r * | sed 's/ \*/  /' > ../SHA256SUMS.new
	mv ../SHA256SUMS.new SHA256SUMS

.PHONY: release/chart
release/chart: ## Package the chart into ./build for a version and the digest of its image (VERSION=v0.1.0 DIGEST=sha256:...)
	if [[ ! "$(DIGEST)" =~ ^sha256:[0-9a-f]{64}$$ ]]; then
		echo "Usage: make release/chart VERSION=v0.1.0 DIGEST=sha256:<the image's digest>"
		exit 2
	fi
	rm -rf ./build/chart
	mkdir -p ./build
	cp -R charts/fob ./build/chart
	sed 's/^  digest: .*/  digest: $(DIGEST)/' charts/fob/values.yaml > ./build/chart/values.yaml
	helm package ./build/chart --version "$(patsubst v%,%,$(VERSION))" --app-version "$(VERSION)" --destination ./build

.PHONY: clean
clean: ## Remove build output
	rm -rf ./build

##@ Test

.PHONY: test
test: ## Run the tests
	$(GO) test ./...

.PHONY: test/race
test/race: ## Run the tests with the race detector
	$(GO) test -race ./...

# -count=1 because the database is not an input go's test cache can see.
.PHONY: test/db
test/db: ## Run every test, the database tests included, against Postgres (start it with make serve/postgres)
	FOB_DATABASE_URL='$(TEST_DATABASE_URL)' $(GO) test -race -count=1 ./...

FUZZTIME ?= 10m

# Finds the targets itself, so a new one cannot be forgotten. go test fuzzes one
# at a time. A failure does not stop the rest. Without a limit, go test spends most
# of the time on making inputs shorter; and more workers than four want more
# connections than Postgres has.
.PHONY: test/fuzz
test/fuzz: ## Fuzz every target for FUZZTIME=10m each, against Postgres (start it with make serve/postgres)
	export FOB_DATABASE_URL='$(TEST_DATABASE_URL)'
	targets="$$(grep -rEo '^func Fuzz[A-Za-z0-9_]+' --include='*_test.go' cmd internal)"
	failed=()
	while IFS=: read -r file name; do
		name="$${name#func }"
		echo "== $$name in $${file%/*}"
		$(GO) test -run '^$$' -fuzz "^$$name\$$" -fuzztime '$(FUZZTIME)' -fuzzminimizetime 100x -parallel 4 "./$${file%/*}" </dev/null || failed+=("$${file%/*} $$name")
	done <<<"$$targets"
	if [[ $${#failed[@]} -gt 0 ]]; then
		printf 'Failed: %s\n' "$${failed[@]}"
		echo "An input that failed is in testdata/fuzz of its package. Fix the bug, and commit the file with it."
		exit 1
	fi

DOTENV_READERS := $(CURDIR)/build/dotenv-readers

.PHONY: test/dotenv
test/dotenv: ## Check that bash, Node, python-dotenv and Docker Compose read Fob's .env files alike (needs all four and network)
	for tool in bash node npm python3 docker; do
		if ! command -v "$$tool" >/dev/null 2>&1; then
			echo "$$tool is not installed. Install it, then run \`make test/dotenv\` again."
			exit 1
		fi
	done
	mkdir -p '$(DOTENV_READERS)'
	npm install --silent --no-save --ignore-scripts --prefix '$(DOTENV_READERS)' dotenv@18.0.10
	python3 -m pip install --quiet --disable-pip-version-check --upgrade --target '$(DOTENV_READERS)/python' python-dotenv==1.2.4
	FOB_DOTENV_READERS='$(DOTENV_READERS)' $(GO) test -count=1 ./internal/dotenv

# --network none leaves the container with its loopback only, so a restore that
# needed anything but the file, a recovery key and the database would fail. The
# container goes away by itself once it stops.
.PHONY: test/restore
test/restore: ## Back up and restore with each recovery key where there is no network but the database (needs Docker)
	if ! docker info >/dev/null 2>&1; then
		echo "Docker is not running. Start Docker Desktop (or the docker daemon), then run \`make test/restore\` again."
		exit 1
	fi
	mkdir -p ./build/restore
	export CGO_ENABLED=0 GOOS=linux GOARCH="$$(docker version --format '{{.Server.Arch}}')"
	$(GO) build -o ./build/restore/age filippo.io/age/cmd/age
	$(GO) test -c -o ./build/restore/backup.test ./internal/backup
	box="$$(docker run --detach --rm --network none --env POSTGRES_USER=fob --env POSTGRES_PASSWORD=fob "$${POSTGRES_IMAGE:-postgres:18}")"
	trap 'docker stop "$$box" >/dev/null' EXIT
	for try in {1..60}; do
		if docker exec "$$box" pg_isready --quiet --host 127.0.0.1 --username fob; then break; fi
		if [[ $$try == 60 ]]; then
			echo "Postgres did not start in the container. Check \`docker logs $$box\`."
			exit 1
		fi
		sleep 1
	done
	docker exec "$$box" mkdir -p /fob/internal/backup /fob/internal/db
	docker cp --quiet ./build/restore/. "$$box:/fob"
	docker cp --quiet ./internal/backup/testdata "$$box:/fob/internal/backup/testdata"
	docker cp --quiet ./internal/db/migrations "$$box:/fob/internal/db/migrations"
	docker exec --workdir /fob/internal/backup --env FOB_AGE=/fob/age \
		--env FOB_DATABASE_URL='postgres://fob:fob@127.0.0.1:5432/fob?sslmode=disable' "$$box" /fob/backup.test -test.v

.PHONY: test/kind
test/kind: ## Install the chart in kind, then scale, kill pods and upgrade under load (needs Docker, kind, helm, kubectl)
	MAKE='$(MAKE)' ./packaging/kind/test.sh

.PHONY: test/systemd
test/systemd: ## Follow the Linux guides in virtual machines, with a TPM2 and without (needs qemu and swtpm)
	MAKE='$(MAKE)' ./packaging/systemd/test.sh

PROMTOOL := docker run --rm --volume '$(CURDIR)/packaging/monitoring:/rules:ro' --workdir /rules --entrypoint promtool prom/prometheus:v3.17.0@sha256:a6f2ddb4d32d78318cb4b13444db5bc15121785be19b74599ae1067a9a20761c

.PHONY: test/rules
test/rules: ## Test the alert rules with promtool (needs Docker)
	if ! docker info >/dev/null 2>&1; then
		echo "Docker is not running. Start Docker Desktop (or the docker daemon), then run \`make test/rules\` again."
		exit 1
	fi
	$(PROMTOOL) check config prometheus.yaml
	$(PROMTOOL) test rules rules_test.yaml

.PHONY: test/action
test/action: ## Test the script of the GitHub Action, with a release made here in place of a real one
	./packaging/action/test.sh

.PHONY: test/chart
test/chart: ## Check what the chart renders (needs helm)
	MAKE='$(MAKE)' ./packaging/chart/test.sh

.PHONY: test/backup-fixture
test/backup-fixture: ## Write a backup of the current schema version for later releases to restore; run it after adding a migration
	FOB_DATABASE_URL='$(TEST_DATABASE_URL)' UPDATE_BACKUP_FIXTURE=1 $(GO) test -count=1 -run TestRestoreOfEarlierReleases ./internal/backup

.PHONY: test/deploy
test/deploy: ## Test External Secrets and systemd in a kind cluster of its own (needs Docker, helm, kubectl and network)
	if ! docker info >/dev/null 2>&1; then
		echo "Docker is not running. Start Docker Desktop (or the docker daemon), then run \`make test/deploy\` again."
		exit 1
	fi
	FOB_TEST_KIND=1 $(GO) test -count=1 -timeout 20m -v ./e2e

.PHONY: test/golden
test/golden: ## Rewrite the CLI's golden files (cmd/fob/testdata) from the current output; review the diff
	UPDATE_GOLDEN=1 $(GO) test -count=1 ./cmd/fob

##@ Code Quality

.PHONY: check
check: check/format check/tidy check/lint check/sqlc test ## Check formatting, tidiness, lint, and tests without changing files

.PHONY: check/format
check/format: ## Fail if any Go file needs formatting
	$(GO) tool golangci-lint fmt --diff $(GOLINT_ARGS) || { echo "Files need formatting (run \`make format\`)."; exit 1; }

.PHONY: check/lint
check/lint: ## Run golangci-lint without fixing
	$(GO) tool golangci-lint run $(GOLINT_ARGS) ./... || { echo "Lint failed (run \`make fix\` for what can be fixed automatically)."; exit 1; }

.PHONY: check/tidy
check/tidy: ## Fail if go mod tidy would change go.mod or go.sum
	$(GO) mod tidy -diff || { echo "go.mod and go.sum are not tidy (run \`make tidy\`)."; exit 1; }

.PHONY: check/sqlc
check/sqlc: ## Fail if the generated sqlc code in internal/db is stale
	$(GO) tool sqlc diff || { echo "Generated sqlc code is stale (run \`make generate/sqlc\` and commit the result)."; exit 1; }

.PHONY: check/vuln
check/vuln: ## Fail on reachable known vulnerabilities (needs network, so not part of make check)
	$(GO) tool govulncheck ./...

# Not part of make check: it needs a pull request number and the network.
.PHONY: check/attribution
check/attribution: ## Fail if a pull request carries AI attribution (PR=number)
	if [[ -z "$(PR)" ]]; then
		echo "Usage: make check/attribution PR=<pull request number>"
		exit 2
	fi
	if ! command -v gh >/dev/null 2>&1; then
		echo "gh is not installed. Install the GitHub CLI (https://cli.github.com), then run \`gh auth login\`."
		exit 1
	fi
	# One line per line of the title, the description, and each commit message,
	# labeled with where it came from, so a match says what to edit.
	if ! lines="$$(gh pr view "$(PR)" --json title,body,commits --jq '"title: " + .title, (.body | split("\n")[] | "description: " + .), (.commits[] | "commit \(.oid[0:8]): " + (.messageHeadline, (.messageBody | split("\n")[])))')"; then
		echo "Could not read pull request #$(PR). Check the number, and run \`gh auth login\` (in CI, set GH_TOKEN)."
		exit 1
	fi
	if hits="$$(printf '%s\n' "$$lines" | tr -d '\r' | grep -iE -- '$(ATTRIBUTION_PATTERN)')"; then
		echo "Pull request #$(PR) carries AI attribution:"
		printf '%s\n' "$$hits" | sed 's/^/  /'
		echo "Remove it: edit the pull request title or description, or amend the commit and push. Then re-run this check."
		exit 1
	fi
	echo "Pull request #$(PR) carries no AI attribution."

.PHONY: generate/sqlc
generate/sqlc: ## Generate the Go code in internal/db from sql/queries and the migrations
	$(GO) tool sqlc generate

.PHONY: format
format: ## Format Go code (gci, gofumpt, goimports)
	$(GO) tool golangci-lint fmt $(GOLINT_ARGS)

.PHONY: fix
fix: ## Apply lint autofixes, then format
	$(GO) tool golangci-lint run --fix $(GOLINT_ARGS) ./...
	$(MAKE) format

.PHONY: tidy
tidy: ## Run go mod tidy
	$(GO) mod tidy

##@ Helpers

.PHONY: help
help: ## Show this help
	awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n"} /^[a-zA-Z0-9_\/-]+:.*?##/ { printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2 } /^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) } ' $(MAKEFILE_LIST)
