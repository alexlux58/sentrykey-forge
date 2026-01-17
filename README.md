# 🔐 SentryKey Forge

[![CI/CD](https://github.com/yourname/sentrykey-forge/actions/workflows/ci.yml/badge.svg)](https://github.com/yourname/sentrykey-forge/actions/workflows/ci.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/yourname/sentrykey-forge)](https://goreportcard.com/report/github.com/yourname/sentrykey-forge)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

A production-grade secret detection and exposure monitoring tool that scans your assets for leaked credentials, API keys, and sensitive data. Features intelligent deduplication to eliminate alert fatigue, optional AI-powered triage, and multi-format reporting including GitHub/GitLab-native SARIF output.

## 🎯 Key Features

- **Multi-Scanner Support**: Orchestrates Gitleaks and Trufflehog for comprehensive coverage
- **SHA-256 Deduplication**: Reduces alert noise by 90%+ through intelligent fingerprinting
- **AI-Powered Triage**: Optional OpenAI/Anthropic integration to classify findings (with strict redaction)
- **SARIF Output**: Native integration with GitHub Advanced Security and GitLab Security Dashboard
- **Secure by Design**: Non-root containers, encrypted storage, never stores raw secrets
- **Enterprise Alerting**: Slack, Email, and generic webhook integrations

## 🏗️ Architecture

```mermaid
flowchart TB
    subgraph Targets["📁 Scan Targets"]
        REPO[Git Repos]
        LOCAL[Local Paths]
        BUCKET[S3 Buckets]
    end

    subgraph Forge["🔐 SentryKey Forge"]
        ORCH[Orchestrator]
        
        subgraph Scanners["Scanner Pool"]
            GL[Gitleaks]
            TH[Trufflehog]
        end
        
        subgraph Processing["Processing Pipeline"]
            ALLOW[Allowlist Filter]
            DEDUP[(SQLite\nDeduplication)]
            AI[AI Triage\n*Optional*]
        end
        
        subgraph Output["Output Formats"]
            JSON[JSON]
            HTML[HTML Report]
            SARIF[SARIF]
            CSV[CSV]
        end
    end

    subgraph Alerts["📢 Alerting"]
        SLACK[Slack]
        EMAIL[Email]
        WEBHOOK[Webhook]
    end

    Targets --> ORCH
    ORCH --> Scanners
    Scanners --> ALLOW
    ALLOW --> DEDUP
    DEDUP --> AI
    AI --> Output
    DEDUP --> Alerts
```

## 🚀 Quick Start

### Prerequisites

- Go 1.23+ (for building from source)
- Docker (recommended for deployment)
- At least one scanner installed:
  - [Gitleaks](https://github.com/gitleaks/gitleaks) 
  - [Trufflehog](https://github.com/trufflesecurity/trufflehog)

### Installation

**Option 1: Docker (Recommended)**
```bash
docker pull ghcr.io/yourname/sentrykey-forge:latest
```

**Option 2: Build from Source**
```bash
git clone https://github.com/yourname/sentrykey-forge.git
cd sentrykey-forge
go build -o forge ./cmd/forge
```

### Basic Usage

```bash
# 1. Copy example config
cp configs/config.example.yaml configs/config.yaml

# 2. Edit configuration
vim configs/config.yaml

# 3. Run scan
./forge --config configs/config.yaml

# Or with Docker
docker run -v $(pwd)/scan-target:/scan:ro \
           -v $(pwd)/configs:/app/configs:ro \
           -v $(pwd)/reports:/app/reports \
           ghcr.io/yourname/sentrykey-forge:latest
```

### Demo Mode

Test with synthetic data (safe for demonstrations):

```bash
# Create test data
mkdir -p test_data
echo 'aws_access_key_id=AKIAEXAMPLE1234567890' > test_data/demo.txt

# Run in demo mode
./forge --demo
```

## ⚙️ Configuration

Configuration is managed via YAML. See [configs/config.example.yaml](configs/config.example.yaml) for all options.

### Essential Settings

```yaml
targets:
  repos:
    - path: "/path/to/scan"
      type: "local"

scanning:
  scanners: ["gitleaks", "trufflehog"]
  concurrency: 4
  severity_filter: "MEDIUM"

ai:
  enabled: false  # Set true + provide OPENAI_API_KEY
  max_daily_requests: 50

reporting:
  formats: ["json", "html", "sarif"]
```

### Environment Variables

| Variable | Description |
|----------|-------------|
| `OPENAI_API_KEY` | OpenAI API key for AI triage |
| `ANTHROPIC_API_KEY` | Anthropic API key (alternative) |
| `FORGE_DB_ENCRYPTION_KEY` | AES-256 key for encrypting stored data |
| `SLACK_WEBHOOK_URL` | Slack webhook for alerts |
| `EMAIL_SMTP_USER` | SMTP username |
| `EMAIL_SMTP_PASS` | SMTP password |

## 📊 Output Formats

### SARIF (GitHub/GitLab Integration)

SARIF output integrates directly with GitHub Advanced Security:

```bash
# Generate SARIF
./forge --config configs/config.yaml

# Upload to GitHub (in CI)
gh api -X POST /repos/{owner}/{repo}/code-scanning/sarifs \
  -f commit_sha=$(git rev-parse HEAD) \
  -f ref=refs/heads/main \
  -f sarif=$(gzip -c reports/findings_*.sarif | base64)
```

### HTML Report

Beautiful, shareable reports with severity breakdown and AI analysis:

![HTML Report Preview](docs/report-preview.png)

## 🔒 Security Considerations

### What We NEVER Do

- ❌ Store raw secrets in the database (only SHA-256 hashes)
- ❌ Send actual secrets to AI APIs (strict redaction)
- ❌ Run containers as root
- ❌ Store API keys in configuration files

### What We DO

- ✅ Use AES-256-GCM encryption for sensitive fields
- ✅ Validate all paths to prevent traversal attacks
- ✅ Rate-limit AI API calls with daily quotas
- ✅ Sign container images with Cosign (keyless OIDC)
- ✅ Generate SBOM for supply chain transparency

## 🛠️ Development

### Project Structure

```
sentrykey-forge/
├── cmd/forge/           # CLI entry point
├── internal/
│   ├── ai/              # AI triage client
│   ├── config/          # Configuration parsing
│   ├── reporting/       # Report generation
│   ├── scanner/         # Scanner orchestration
│   ├── store/           # SQLite database
│   └── webhook/         # Alerting integrations
├── configs/             # Example configurations
├── deploy/              # Docker & compose files
└── docs/                # Documentation
```

### Running Tests

```bash
go test -v -race ./...
```

### Contributing

1. Fork the repository
2. Create a feature branch
3. Run `golangci-lint run` before committing
4. Submit a pull request

## 📈 Metrics & Observability

The tool tracks:

- **Scan metrics**: Duration, targets scanned, findings per scanner
- **Deduplication savings**: How many redundant alerts were suppressed
- **AI usage**: Daily request count, tokens consumed

Access via the JSON report's `metadata` section.

## 🗺️ Roadmap

- [ ] Git diff-based incremental scanning
- [ ] Kubernetes CronJob deployment
- [ ] Prometheus metrics endpoint
- [ ] PagerDuty integration
- [ ] Policy-as-code (OPA/Rego)

## 📄 License

MIT License - see [LICENSE](LICENSE) for details.

## 🙏 Acknowledgments

- [Gitleaks](https://github.com/gitleaks/gitleaks) - Fast secret scanner
- [Trufflehog](https://github.com/trufflesecurity/trufflehog) - Credential verification
- [Cosign](https://github.com/sigstore/cosign) - Container signing

---

Built with ❤️ for the security community
