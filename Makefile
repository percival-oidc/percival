GOLANGCI_LINT := go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0

.PHONY: all
all: help

## Development:
run: ## Run the provider on http://localhost:8080 with config.yaml
	@go run ./cmd

image: ## Build the production image (percival:latest)
	@docker build -t percival:latest .

## Testing:
test: ## Run tests with race detection
	@go test -race ./...

test-verbose: ## Run tests with verbose output
	@go test -v -race ./...

qa: ## Run every flow end to end against the built binary (needs curl, jq, openssl, xxd)
	@./scripts/qa.sh

coverage: ## Run tests with coverage report
	@go test -coverpkg=./internal/... -cover ./...

coverage-html: ## Generate HTML coverage report
	@go test -coverpkg=./internal/... -covermode=count -coverprofile=coverage.out ./...
	@go tool cover -html=coverage.out -o coverage.html
	@echo "Coverage report generated: coverage.html"

## Code Quality:
lint: ## Run golangci-lint
	@$(GOLANGCI_LINT) run --timeout=5m

fmt: ## Format Go source code
	@go fmt ./...

vet: ## Run go vet
	@go vet ./...

## Utilities:
mod: ## Tidy Go module
	@go mod tidy

help: ## Show this help
	@echo 'Usage: make <target>'
	@awk 'BEGIN {FS = ":.*?## "} { \
		if (/^[a-zA-Z_-]+:.*?##.*$$/) {printf "    %-16s %s\n", $$1, $$2} \
		else if (/^## .*$$/) {printf "  %s\n", substr($$1,4)} \
		}' $(MAKEFILE_LIST)
