# SentryKey Forge Makefile
# Run 'make help' for available commands

.PHONY: help build test lint run demo docker clean

# Variables
BINARY_NAME := forge
VERSION := $(shell git describe --tags --always 2>/dev/null || echo "dev")
BUILD_DIR := ./bin
DOCKER_IMAGE := sentrykey-forge
GO_FILES := $(shell find . -name '*.go' -not -path './vendor/*')

# Default target
.DEFAULT_GOAL := help

## help: Show this help message
help:
	@echo "SentryKey Forge - Build & Development Commands"
	@echo ""
	@echo "Usage: make [target]"
	@echo ""
	@sed -n 's/^##//p' $(MAKEFILE_LIST) | column -t -s ':' | sed -e 's/^/ /'

## build: Build the binary
build:
	@echo "Building $(BINARY_NAME)..."
	@mkdir -p $(BUILD_DIR)
	CGO_ENABLED=1 go build -ldflags="-s -w -X main.version=$(VERSION)" \
		-o $(BUILD_DIR)/$(BINARY_NAME) ./cmd/forge
	@echo "Built: $(BUILD_DIR)/$(BINARY_NAME)"

## test: Run unit tests
test:
	@echo "Running tests..."
	go test -v -race -coverprofile=coverage.out ./...
	@go tool cover -func=coverage.out | tail -n 1

## lint: Run linters
lint:
	@echo "Running linters..."
	@which golangci-lint > /dev/null || (echo "Installing golangci-lint..." && go install github.com/golangci/golangci-lint/cmd/golangci-lint@latest)
	golangci-lint run --timeout=5m

## run: Run the scanner with default config
run: build
	@echo "Running scanner..."
	$(BUILD_DIR)/$(BINARY_NAME) --config configs/config.yaml

## demo: Run in demo mode with test data
demo: build setup-test-data
	@echo "Running in demo mode..."
	$(BUILD_DIR)/$(BINARY_NAME) --demo

## setup-test-data: Create test data for demo mode
setup-test-data:
	@mkdir -p test_data
	@echo 'aws_access_key_id=AKIAEXAMPLE1234567890' > test_data/secrets.txt
	@echo 'aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY' >> test_data/secrets.txt
	@echo 'DATABASE_URL=postgres://user:password123@localhost/db' >> test_data/config.env
	@echo 'GITHUB_TOKEN=ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx' >> test_data/app.py
	@echo "Test data created in ./test_data"

## docker-build: Build Docker image
docker-build:
	@echo "Building Docker image..."
	docker build -t $(DOCKER_IMAGE):$(VERSION) -f deploy/Dockerfile .
	docker tag $(DOCKER_IMAGE):$(VERSION) $(DOCKER_IMAGE):latest

## docker-run: Run in Docker container
docker-run: docker-build setup-test-data
	@echo "Running in Docker..."
	docker run --rm \
		-v $(PWD)/test_data:/scan:ro \
		-v $(PWD)/configs/config.example.yaml:/app/configs/config.yaml:ro \
		-v $(PWD)/reports:/app/reports \
		-v $(PWD)/data:/app/data \
		$(DOCKER_IMAGE):latest

## compose-up: Start with Docker Compose
compose-up:
	@echo "Starting with Docker Compose..."
	cd deploy && docker compose up --build

## compose-down: Stop Docker Compose
compose-down:
	@echo "Stopping Docker Compose..."
	cd deploy && docker compose down

## install-tools: Install development tools
install-tools:
	@echo "Installing development tools..."
	go install github.com/golangci/golangci-lint/cmd/golangci-lint@latest
	@echo "Checking for gitleaks..."
	@which gitleaks > /dev/null || echo "Please install gitleaks: https://github.com/gitleaks/gitleaks#installing"
	@echo "Checking for trufflehog..."
	@which trufflehog > /dev/null || echo "Please install trufflehog: https://github.com/trufflesecurity/trufflehog#installation"

## doctor: Check system requirements
doctor:
	@echo "Checking system requirements..."
	@echo ""
	@echo "Go version:"
	@go version
	@echo ""
	@echo "Required tools:"
	@printf "  %-15s " "gitleaks:" && (which gitleaks > /dev/null 2>&1 && gitleaks version || echo "NOT FOUND")
	@printf "  %-15s " "trufflehog:" && (which trufflehog > /dev/null 2>&1 && trufflehog --version 2>&1 | head -1 || echo "NOT FOUND")
	@printf "  %-15s " "docker:" && (which docker > /dev/null 2>&1 && docker --version || echo "NOT FOUND")
	@printf "  %-15s " "golangci-lint:" && (which golangci-lint > /dev/null 2>&1 && golangci-lint --version || echo "NOT FOUND")
	@echo ""

## clean: Clean build artifacts
clean:
	@echo "Cleaning..."
	rm -rf $(BUILD_DIR)
	rm -rf reports/
	rm -rf data/
	rm -f coverage.out
	rm -rf test_data/

## gen-config: Generate configuration file from example
gen-config:
	@if [ -f configs/config.yaml ]; then \
		echo "configs/config.yaml already exists. Remove it first or edit manually."; \
	else \
		cp configs/config.example.yaml configs/config.yaml; \
		echo "Created configs/config.yaml - edit it for your environment"; \
	fi

## report: Open the latest HTML report
report:
	@LATEST=$$(ls -t reports/*.html 2>/dev/null | head -1); \
	if [ -n "$$LATEST" ]; then \
		echo "Opening $$LATEST"; \
		open "$$LATEST" 2>/dev/null || xdg-open "$$LATEST" 2>/dev/null || echo "Open manually: $$LATEST"; \
	else \
		echo "No HTML reports found. Run 'make demo' first."; \
	fi

## ci: Run CI checks locally
ci: lint test build
	@echo ""
	@echo "✅ All CI checks passed!"
