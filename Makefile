.PHONY: coverage coverage-full coverage-merge-children help build build-debug self-check test test-live test-fuzz integration integration-venice integration-neardirect integration-nearcloud integration-nanogpt integration-phalacloud integration-chutes integration-tinfoil integration-tinfoil-direct integration-neardirect-fixture integration-venice-fixture integration-nearcloud-fixture integration-chutes-fixture integration-tinfoil-fixture integration-tinfoil-direct-fixture vet teeplint lint check clean reports report-venice report-venice-aci report-neardirect report-nearcloud report-nanogpt report-phalacloud report-chutes report-tinfoil report-tinfoil-direct e2e-venice

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse HEAD 2>/dev/null || echo unknown)
LDFLAGS  = -X main.Version=$(VERSION) -X main.Commit=$(COMMIT)

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*##' $(MAKEFILE_LIST) | awk -F ':.*## ' '{printf "  %-22s %s\n", $$1, $$2}'

build: ## Build the teep binary
	go build -ldflags "$(LDFLAGS)" -trimpath -o teep ./cmd/teep

build-debug: ## Build with debug tag (enables --force flag for serve)
	go build -tags debug -ldflags "$(LDFLAGS)" -trimpath -o teep ./cmd/teep

self-check: build ## Build and run self-check
	./teep self-check

test: ## Run unit tests with race detector (-short skips integration)
	go test -short -race ./cmd/... ./internal/...

# Tests that run in a subprocess (testtls.RunWithFallbackRoot) write their own
# profiles to COVER_CHILDREN; the coverage targets add them to coverage.out.
COVER_CHILDREN := $(CURDIR)/coverage-children

coverage: ## Generate coverage report (short mode; outputs coverage.html)
	rm -rf "$(COVER_CHILDREN)" && mkdir -p "$(COVER_CHILDREN)"
	TEEP_TEST_CHILD_COVERDIR="$(COVER_CHILDREN)" go test -short -race -count=1 \
	    -coverprofile=coverage.out -covermode=atomic \
	    -coverpkg=./cmd/...,./internal/... \
	    ./cmd/... ./internal/...
	$(MAKE) --no-print-directory coverage-merge-children
	go tool cover -func=coverage.out | tail -5
	go tool cover -html=coverage.out -o coverage.html
	@echo "Coverage HTML written to coverage.html"

coverage-full: ## Full coverage without -short (live integration tests still need API keys)
	rm -rf "$(COVER_CHILDREN)" && mkdir -p "$(COVER_CHILDREN)"
	TEEP_TEST_CHILD_COVERDIR="$(COVER_CHILDREN)" go test -race -count=1 \
	    -coverprofile=coverage.out -covermode=atomic \
	    -coverpkg=./cmd/...,./internal/... \
	    ./cmd/... ./internal/...
	$(MAKE) --no-print-directory coverage-merge-children
	go tool cover -func=coverage.out | tail -5
	go tool cover -html=coverage.out -o coverage.html
	@echo "Coverage HTML written to coverage.html"

coverage-merge-children: # Add the subprocess profiles to coverage.out (each line after its mode line)
	@for f in "$(COVER_CHILDREN)"/*.out; do \
	    [ -e "$$f" ] || continue; \
	    if [ ! -s "$$f" ]; then echo "empty subprocess coverage profile: $$f" >&2; exit 1; fi; \
	    tail -n +2 "$$f" >> coverage.out || exit 1; \
	 done; rm -rf "$(COVER_CHILDREN)"

test-live: ## Run live network tests (dials external hosts, requires internet)
	TEEP_LIVE_TESTS=1 go test -count=1 -race -v ./internal/tlsct/ -run TestLive

# integration-tinfoil-direct and report-tinfoil-direct are not in the aggregate targets: tinfoil_v3_direct is disabled.
integration: integration-concurrent-providers integration-tinfoil integration-neardirect integration-nearcloud integration-venice integration-chutes integration-phalacloud integration-nanogpt integration-tinfoil-fixture integration-tinfoil-direct-fixture integration-neardirect-fixture integration-nearcloud-fixture integration-venice-fixture integration-chutes-fixture ## Run all integration tests

VENICE_E2EE_MODEL ?= e2ee-glm-5-3-flash
integration-venice: ## Run Venice integration tests with VENICE_API_KEY and VENICE_E2EE_MODEL
	TEEP_TESTS_LOAD_DOTENV=1 VENICE_E2EE_MODEL=$(VENICE_E2EE_MODEL) go test -count=1 -v -race -timeout 300s -run TestIntegration_Venice ./internal/proxy/

integration-neardirect: ## Run NEAR Direct integration tests (requires NEARAI_API_KEY)
	TEEP_TESTS_LOAD_DOTENV=1 go test -count=1 -v -race -timeout 600s -run TestIntegration_NearDirect ./internal/proxy/

integration-nearcloud: ## Run NearCloud gateway integration tests (requires NEARAI_API_KEY)
	TEEP_TESTS_LOAD_DOTENV=1 go test -count=1 -v -race -timeout 600s -run TestIntegration_NearCloud ./internal/proxy/

integration-nanogpt: ## Run NanoGPT integration tests (requires NANOGPT_API_KEY)
	TEEP_TESTS_LOAD_DOTENV=1 go test -count=1 -v -race -timeout 120s -run TestIntegration_NanoGPT ./internal/proxy/

integration-phalacloud: ## Run Phala Cloud integration tests (requires PHALA_API_KEY)
	TEEP_TESTS_LOAD_DOTENV=1 go test -count=1 -v -race -timeout 120s -run TestIntegration_PhalaCloud ./internal/proxy/

integration-chutes: ## Run Chutes integration tests (requires CHUTES_API_KEY)
	TEEP_TESTS_LOAD_DOTENV=1 go test -count=1 -v -race -timeout 600s -run TestIntegration_Chutes ./internal/proxy/

integration-neardirect-fixture: ## Run NEAR Direct fixture integration test (no API key needed)
	go test -v -race -timeout 60s -run TestIntegration_NearDirect_Fixture ./internal/integration/
	go test -v -race -timeout 60s -run TestLauncherIndexCoverage/neardirect_near ./internal/integration/

integration-venice-fixture: ## Run Venice fixture integration tests (no API key needed)
	go test -v -race -timeout 60s -run 'Test(Integration|VerifyRun|VerifyReplay)_.*Venice|TestVenice' ./internal/integration/
	go test -v -race -timeout 60s -run TestLauncherIndexCoverage/venice_dstack ./internal/integration/

integration-nearcloud-fixture: ## Run NearCloud fixture integration test (no API key needed)
	go test -v -race -timeout 60s -run TestIntegration_NearCloud_Fixture ./internal/integration/
	go test -v -race -timeout 60s -run TestLauncherIndexCoverage/nearcloud_gateway ./internal/integration/

integration-chutes-fixture: ## Run Chutes fixture integration test (no API key needed)
	go test -v -race -timeout 60s -run TestIntegration_Chutes_Fixture ./internal/integration/

integration-tinfoil: ## Run Tinfoil cloud integration tests (requires TINFOIL_API_KEY)
	TEEP_TESTS_LOAD_DOTENV=1 go test -count=1 -v -race -timeout 300s -run 'TestIntegration_Tinfoil($$|KeyRecovery)' ./internal/proxy/

integration-tinfoil-direct: ## Run Tinfoil direct integration tests (requires TINFOIL_API_KEY)
	TEEP_TESTS_LOAD_DOTENV=1 go test -count=1 -v -race -timeout 300s -run TestIntegration_TinfoilDirect ./internal/proxy/

integration-tinfoil-fixture: ## Run Tinfoil cloud fixture integration test (no API key needed)
	go test -v -race -timeout 60s -run TestIntegration_Tinfoil_Fixture$$ ./internal/integration/

integration-tinfoil-direct-fixture: ## Run Tinfoil direct fixture integration test (no API key needed)
	go test -v -race -timeout 60s -run TestIntegration_TinfoilDirect_Fixture ./internal/integration/

vet: ## Run go vet
	go vet ./cmd/... ./internal/...

teeplint: ## Run architectural linter
	go run ./cmd/teeplint

lint: vet teeplint ## Run go mod tidy check + gofmt + go vet + golangci-lint + teeplint
	@echo "go mod tidy check..."
	go mod tidy -diff
	@echo "gofmt check..."
	@test -z "$$(gofmt -l cmd/ internal/)" || { gofmt -l cmd/ internal/; exit 1; }
	golangci-lint run ./cmd/... ./internal/...

FUZZTIME ?= 30s

test-fuzz: ## Fuzz all attestation parsers (FUZZTIME=30s by default)
	@for pkg in internal/formatdetect internal/jsonstrict internal/provider \
	             internal/provider/neardirect internal/provider/nearcloud \
	             internal/provider/venice internal/provider/nanogpt \
	             internal/provider/chutes internal/provider/phalacloud; do \
		echo "=== fuzzing $$pkg ($(FUZZTIME)) ==="; \
		go test -fuzz=. -fuzztime=$(FUZZTIME) ./$$pkg/ || exit 1; \
	done

check: lint test ## Run lint + test

reports: report-tinfoil report-neardirect report-nearcloud report-venice report-venice-aci report-chutes report-phalacloud report-nanogpt ## Run all attestation reports

report-venice: build ## Verify Venice near-v4 attestation (requires VENICE_API_KEY)
	./teep verify venice --model e2ee-glm-5-3-flash --log-level debug --capture /tmp/teep-attestation-venice

report-venice-aci: build ## Verify Venice ACI/1 attestation (requires VENICE_API_KEY)
	./teep verify venice --model e2ee-glm-5-3-p --log-level debug --capture /tmp/teep-attestation-venice-aci

report-neardirect: build ## Verify NEAR Direct attestation (requires NEARAI_API_KEY)
	./teep verify neardirect --model z-ai/glm-5.3-flash --log-level debug --capture /tmp/teep-attestation-neardirect

report-nearcloud: build ## Verify NearCloud gateway attestation (requires NEARAI_API_KEY)
	./teep verify nearcloud --model z-ai/glm-5.3-flash --log-level debug --capture /tmp/teep-attestation-nearcloud

report-nanogpt: build ## Verify NanoGPT attestation (requires NANOGPT_API_KEY)
	./teep verify nanogpt --model TEE/gemma-4-31b-it --log-level debug --capture /tmp/teep-attestation-nanogpt

report-phalacloud: build ## Verify Phala Cloud attestation (requires PHALA_API_KEY)
	./teep verify phalacloud --model qwen/qwen4-35b-a3b --log-level debug --capture /tmp/teep-attestation-phalacloud

report-chutes: build ## Verify Chutes attestation (requires CHUTES_API_KEY)
	./teep verify chutes --model deepseek-ai/DeepSeek-V4.1-Flash-1214-TEE --log-level debug --capture /tmp/teep-attestation-chutes

report-tinfoil: build ## Verify Tinfoil cloud attestation (requires TINFOIL_API_KEY)
	./teep verify tinfoil_v3_cloud --model llama3-3-70b --log-level debug --capture /tmp/teep-attestation-tinfoil

report-tinfoil-direct: build ## Verify Tinfoil direct attestation (requires TINFOIL_API_KEY)
	./teep verify tinfoil_v3_direct --model gemma4-31b --log-level debug --capture /tmp/teep-attestation-tinfoil-direct

e2e-venice: ## Run Venice E2E test (requires VENICE_API_KEY)
	./test/e2e-venice.sh

clean: ## Remove built binary
	rm -f teep

.PHONY: integration-concurrent-providers
integration-concurrent-providers: ## Run concurrent NEAR and Tinfoil cloud integration (requires both API keys)
	TEEP_TESTS_LOAD_DOTENV=1 go test -count=1 -v -race -timeout 600s -run '^TestIntegration_ConcurrentProviders$$' ./internal/proxy/
