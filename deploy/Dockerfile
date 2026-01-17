# SentryKey Forge - Multi-stage Dockerfile
# Produces a minimal, secure image with all required scanners

# ========================================
# Stage 1: Build Go application
# ========================================
FROM golang:1.23-alpine AS builder

# Install build dependencies
RUN apk add --no-cache git ca-certificates gcc musl-dev

WORKDIR /src

# Copy go mod files first for layer caching
COPY go.mod go.sum ./
RUN go mod download

# Copy source code
COPY . .

# Build with optimizations
RUN CGO_ENABLED=1 GOOS=linux go build \
    -ldflags="-s -w -X main.version=$(git describe --tags --always 2>/dev/null || echo 'dev')" \
    -o /out/forge ./cmd/forge

# ========================================
# Stage 2: Runtime image
# ========================================
FROM alpine:3.20

# Security: Run as non-root user
RUN addgroup -g 1000 forge && \
    adduser -u 1000 -G forge -h /app -D forge

# Install runtime dependencies
RUN apk add --no-cache \
    ca-certificates \
    tzdata \
    sqlite \
    git \
    jq \
    curl \
    bash

# Install Gitleaks
ARG GITLEAKS_VERSION=8.18.4
RUN curl -sSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_amd64.tar.gz" | \
    tar xz -C /usr/local/bin gitleaks && \
    chmod +x /usr/local/bin/gitleaks

# Install Trufflehog
ARG TRUFFLEHOG_VERSION=3.82.2
RUN curl -sSL "https://github.com/trufflesecurity/trufflehog/releases/download/v${TRUFFLEHOG_VERSION}/trufflehog_${TRUFFLEHOG_VERSION}_linux_amd64.tar.gz" | \
    tar xz -C /usr/local/bin trufflehog && \
    chmod +x /usr/local/bin/trufflehog

# Copy binary from builder
COPY --from=builder /out/forge /usr/local/bin/forge

# Create directories with proper permissions
RUN mkdir -p /app/data /app/reports /app/configs && \
    chown -R forge:forge /app

WORKDIR /app

# Copy default config
COPY --chown=forge:forge configs/config.example.yaml /app/configs/config.example.yaml

# Switch to non-root user
USER forge

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD gitleaks version && trufflehog --version

# Default command
ENTRYPOINT ["forge"]
CMD ["--config", "/app/configs/config.yaml"]
