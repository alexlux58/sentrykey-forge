package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config represents the application configuration
type Config struct {
	Targets    TargetsConfig    `yaml:"targets"`
	AI         AIConfig         `yaml:"ai"`
	Database   DatabaseConfig   `yaml:"database"`
	Scanning   ScanningConfig   `yaml:"scanning"`
	Alerting   AlertingConfig   `yaml:"alerting"`
	Reporting  ReportingConfig  `yaml:"reporting"`
	Allowlist  AllowlistConfig  `yaml:"allowlist"`
}

type TargetsConfig struct {
	Repos      []RepoTarget   `yaml:"repos"`
	Buckets    []BucketTarget `yaml:"buckets"`
	CIArtifacts []CITarget    `yaml:"ci_artifacts"`
}

type RepoTarget struct {
	Path       string `yaml:"path"`
	Type       string `yaml:"type"` // "local", "git"
	Branch     string `yaml:"branch,omitempty"`
	Incremental bool  `yaml:"incremental"` // Use git diff for faster scans
}

type BucketTarget struct {
	URI        string `yaml:"uri"`
	Provider   string `yaml:"provider"` // "s3", "gcs", "azure"
	MaxObjects int    `yaml:"max_objects,omitempty"`
}

type CITarget struct {
	Type    string `yaml:"type"` // "jenkins", "github_actions"
	BaseURL string `yaml:"base_url"`
	JobPath string `yaml:"job_path,omitempty"`
}

type AIConfig struct {
	Enabled          bool          `yaml:"enabled"`
	Provider         string        `yaml:"provider"` // "openai", "anthropic"
	Model            string        `yaml:"model"`
	MaxDailyRequests int           `yaml:"max_daily_requests"`
	Timeout          time.Duration `yaml:"timeout"`
	// API key loaded from environment only - never from config file
}

type DatabaseConfig struct {
	Path            string        `yaml:"path"`
	EncryptSecrets  bool          `yaml:"encrypt_secrets"`
	RetentionDays   int           `yaml:"retention_days"`
	VacuumInterval  time.Duration `yaml:"vacuum_interval"`
}

type ScanningConfig struct {
	Concurrency     int           `yaml:"concurrency"`
	Timeout         time.Duration `yaml:"timeout"`
	Scanners        []string      `yaml:"scanners"` // "gitleaks", "trufflehog"
	SeverityFilter  string        `yaml:"severity_filter"` // "LOW", "MEDIUM", "HIGH", "CRITICAL"
	FailOnSeverity  string        `yaml:"fail_on_severity"`
}

type AlertingConfig struct {
	Email   EmailConfig   `yaml:"email"`
	Slack   SlackConfig   `yaml:"slack"`
	Webhook WebhookConfig `yaml:"webhook"`
}

type EmailConfig struct {
	Enabled  bool     `yaml:"enabled"`
	SMTPHost string   `yaml:"smtp_host"`
	SMTPPort int      `yaml:"smtp_port"`
	From     string   `yaml:"from"`
	To       []string `yaml:"to"`
	// Credentials from environment
}

type SlackConfig struct {
	Enabled    bool   `yaml:"enabled"`
	WebhookURL string `yaml:"webhook_url,omitempty"` // Can also use env
	Channel    string `yaml:"channel"`
}

type WebhookConfig struct {
	Enabled bool   `yaml:"enabled"`
	URL     string `yaml:"url"`
	Headers map[string]string `yaml:"headers,omitempty"`
}

type ReportingConfig struct {
	OutputDir    string   `yaml:"output_dir"`
	Formats      []string `yaml:"formats"` // "json", "sarif", "html", "csv"
	IncludeFixed bool     `yaml:"include_fixed"`
}

type AllowlistConfig struct {
	Paths   []string `yaml:"paths"`   // Regex patterns
	Strings []string `yaml:"strings"` // Known false positives
	Rules   []string `yaml:"rules"`   // Scanner rule IDs to ignore
}

// Validate checks the configuration for errors
func (c *Config) Validate() error {
	var errs []string

	// Validate targets
	if len(c.Targets.Repos) == 0 && len(c.Targets.Buckets) == 0 && len(c.Targets.CIArtifacts) == 0 {
		errs = append(errs, "at least one target must be configured")
	}

	for i, repo := range c.Targets.Repos {
		if repo.Path == "" {
			errs = append(errs, fmt.Sprintf("targets.repos[%d].path is required", i))
		}
		// Security: prevent path traversal
		if strings.Contains(repo.Path, "..") {
			errs = append(errs, fmt.Sprintf("targets.repos[%d].path contains invalid path traversal", i))
		}
		if repo.Type == "" {
			c.Targets.Repos[i].Type = "local"
		}
	}

	// Validate database
	if c.Database.Path == "" {
		errs = append(errs, "database.path is required")
	}
	if strings.Contains(c.Database.Path, "..") {
		errs = append(errs, "database.path contains invalid path traversal")
	}

	// Validate scanning config
	if c.Scanning.Concurrency <= 0 {
		c.Scanning.Concurrency = 4
	}
	if c.Scanning.Timeout <= 0 {
		c.Scanning.Timeout = 10 * time.Minute
	}
	if len(c.Scanning.Scanners) == 0 {
		c.Scanning.Scanners = []string{"gitleaks"}
	}

	// Validate AI config
	if c.AI.Enabled {
		if c.AI.MaxDailyRequests <= 0 {
			c.AI.MaxDailyRequests = 50
		}
		if c.AI.Timeout <= 0 {
			c.AI.Timeout = 30 * time.Second
		}
	}

	// Validate reporting
	if c.Reporting.OutputDir == "" {
		c.Reporting.OutputDir = "./reports"
	}
	if len(c.Reporting.Formats) == 0 {
		c.Reporting.Formats = []string{"json", "html"}
	}

	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// LoadConfig reads and validates configuration from a YAML file
func LoadConfig(path string) (*Config, error) {
	// Security: validate the path
	cleanPath := filepath.Clean(path)
	if strings.Contains(cleanPath, "..") {
		return nil, errors.New("invalid config path: path traversal detected")
	}

	data, err := os.ReadFile(cleanPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read config file: %w", err)
	}

	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("failed to parse config YAML: %w", err)
	}

	// Apply environment variable overrides (never store secrets in config files)
	cfg.applyEnvOverrides()

	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("config validation failed: %w", err)
	}

	return &cfg, nil
}

// applyEnvOverrides applies environment variable overrides for sensitive values
func (c *Config) applyEnvOverrides() {
	// Database encryption key
	if key := os.Getenv("FORGE_DB_ENCRYPTION_KEY"); key != "" {
		c.Database.EncryptSecrets = true
	}

	// AI API key check (actual key retrieved at runtime)
	if os.Getenv("OPENAI_API_KEY") != "" || os.Getenv("ANTHROPIC_API_KEY") != "" {
		// Key exists, AI can be enabled if configured
	}

	// Slack webhook URL override
	if url := os.Getenv("SLACK_WEBHOOK_URL"); url != "" {
		c.Alerting.Slack.WebhookURL = url
	}

	// Email credentials handled at runtime
}

// GetAPIKey retrieves the AI API key from environment
func (c *Config) GetAPIKey() string {
	switch c.AI.Provider {
	case "anthropic":
		return os.Getenv("ANTHROPIC_API_KEY")
	default:
		return os.Getenv("OPENAI_API_KEY")
	}
}
