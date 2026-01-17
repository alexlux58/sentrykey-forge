package scanner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/yourname/sentrykey-forge/internal/store"
)

// Scanner defines the interface for secret scanners
type Scanner interface {
	Name() string
	Scan(ctx context.Context, target string) ([]store.Finding, error)
	Available() bool
}

// Manager coordinates multiple scanners with concurrent execution
type Manager struct {
	scanners    []Scanner
	allowlist   *Allowlist
	concurrency int
	timeout     time.Duration
}

// Allowlist contains patterns to ignore
type Allowlist struct {
	Paths   []*regexp.Regexp
	Strings []string
	Rules   []string
}

// NewManager creates a new scanner manager
func NewManager(scannerNames []string, concurrency int, timeout time.Duration) (*Manager, error) {
	m := &Manager{
		concurrency: concurrency,
		timeout:     timeout,
	}

	for _, name := range scannerNames {
		switch strings.ToLower(name) {
		case "gitleaks":
			m.scanners = append(m.scanners, &GitleaksScanner{})
		case "trufflehog":
			m.scanners = append(m.scanners, &TrufflehogScanner{})
		default:
			return nil, fmt.Errorf("unknown scanner: %s", name)
		}
	}

	return m, nil
}

// SetAllowlist configures the allowlist for filtering results
func (m *Manager) SetAllowlist(paths, strings, rules []string) error {
	m.allowlist = &Allowlist{
		Strings: strings,
		Rules:   rules,
	}

	for _, p := range paths {
		re, err := regexp.Compile(p)
		if err != nil {
			return fmt.Errorf("invalid allowlist path pattern %q: %w", p, err)
		}
		m.allowlist.Paths = append(m.allowlist.Paths, re)
	}

	return nil
}

// ScanResult holds the result of scanning a single target
type ScanResult struct {
	Target   string
	Findings []store.Finding
	Error    error
	Duration time.Duration
}

// ScanTargets scans multiple targets concurrently
func (m *Manager) ScanTargets(ctx context.Context, targets []string) []ScanResult {
	results := make([]ScanResult, len(targets))
	sem := make(chan struct{}, m.concurrency)
	var wg sync.WaitGroup

	for i, target := range targets {
		wg.Add(1)
		go func(idx int, t string) {
			defer wg.Done()

			sem <- struct{}{}        // Acquire
			defer func() { <-sem }() // Release

			start := time.Now()

			// Create timeout context for this target
			scanCtx, cancel := context.WithTimeout(ctx, m.timeout)
			defer cancel()

			findings, err := m.scanTarget(scanCtx, t)
			results[idx] = ScanResult{
				Target:   t,
				Findings: findings,
				Error:    err,
				Duration: time.Since(start),
			}
		}(i, target)
	}

	wg.Wait()
	return results
}

// scanTarget runs all scanners against a single target
func (m *Manager) scanTarget(ctx context.Context, target string) ([]store.Finding, error) {
	var allFindings []store.Finding
	var mu sync.Mutex
	var wg sync.WaitGroup
	errs := make([]error, 0)

	for _, s := range m.scanners {
		if !s.Available() {
			continue
		}

		wg.Add(1)
		go func(scanner Scanner) {
			defer wg.Done()

			findings, err := scanner.Scan(ctx, target)

			mu.Lock()
			defer mu.Unlock()

			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", scanner.Name(), err))
				return
			}

			// Filter through allowlist
			for _, f := range findings {
				if !m.isAllowlisted(&f) {
					// Add source ID
					f.SourceID = computeSourceID(target)
					allFindings = append(allFindings, f)
				}
			}
		}(s)
	}

	wg.Wait()

	if len(errs) > 0 {
		// Return partial results with combined errors
		errMsgs := make([]string, len(errs))
		for i, e := range errs {
			errMsgs[i] = e.Error()
		}
		return allFindings, fmt.Errorf("scanner errors: %s", strings.Join(errMsgs, "; "))
	}

	return allFindings, nil
}

// isAllowlisted checks if a finding should be filtered out
func (m *Manager) isAllowlisted(f *store.Finding) bool {
	if m.allowlist == nil {
		return false
	}

	// Check path patterns
	for _, re := range m.allowlist.Paths {
		if re.MatchString(f.FilePath) {
			return true
		}
	}

	// Check string patterns
	for _, s := range m.allowlist.Strings {
		if strings.Contains(f.MatchPreview, s) {
			return true
		}
	}

	// Check rule IDs
	for _, r := range m.allowlist.Rules {
		if f.RuleID == r {
			return true
		}
	}

	return false
}

// computeSourceID generates a stable ID for a scan target
func computeSourceID(target string) string {
	absPath, err := filepath.Abs(target)
	if err != nil {
		absPath = target
	}
	hash := sha256.Sum256([]byte(absPath))
	return hex.EncodeToString(hash[:8])
}

// CheckAvailability checks which scanners are available
func (m *Manager) CheckAvailability() map[string]bool {
	result := make(map[string]bool)
	for _, s := range m.scanners {
		result[s.Name()] = s.Available()
	}
	return result
}

// ========================================
// Gitleaks Scanner Implementation
// ========================================

// GitleaksScanner wraps the gitleaks tool
type GitleaksScanner struct{}

// GitleaksFinding represents gitleaks JSON output format
type GitleaksFinding struct {
	Description string `json:"Description"`
	StartLine   int    `json:"StartLine"`
	EndLine     int    `json:"EndLine"`
	StartColumn int    `json:"StartColumn"`
	EndColumn   int    `json:"EndColumn"`
	Match       string `json:"Match"`
	Secret      string `json:"Secret"`
	File        string `json:"File"`
	Commit      string `json:"Commit"`
	Entropy     float64 `json:"Entropy"`
	Author      string `json:"Author"`
	Email       string `json:"Email"`
	Date        string `json:"Date"`
	Message     string `json:"Message"`
	RuleID      string `json:"RuleID"`
	Fingerprint string `json:"Fingerprint"`
}

func (g *GitleaksScanner) Name() string {
	return "gitleaks"
}

func (g *GitleaksScanner) Available() bool {
	_, err := exec.LookPath("gitleaks")
	return err == nil
}

func (g *GitleaksScanner) Scan(ctx context.Context, target string) ([]store.Finding, error) {
	// Create temp file for output
	tmpFile, err := os.CreateTemp("", "gitleaks-*.json")
	if err != nil {
		return nil, fmt.Errorf("failed to create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	tmpFile.Close()
	defer os.Remove(tmpPath)

	// Build command
	args := []string{
		"detect",
		"--source", target,
		"--report-format", "json",
		"--report-path", tmpPath,
		"--exit-code", "0", // Don't fail on findings, we'll read the report
	}

	// Check if it's a git repo
	if _, err := os.Stat(filepath.Join(target, ".git")); os.IsNotExist(err) {
		args = append(args, "--no-git")
	}

	cmd := exec.CommandContext(ctx, "gitleaks", args...)
	cmd.Env = append(os.Environ(), "GITLEAKS_ENABLE_UPLOAD=false")

	output, err := cmd.CombinedOutput()
	if err != nil {
		// Check if context was cancelled
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// Gitleaks returns exit code 1 when findings exist, which is fine
		if exitErr, ok := err.(*exec.ExitError); ok && exitErr.ExitCode() == 1 {
			// This is expected when findings exist
		} else {
			return nil, fmt.Errorf("gitleaks execution failed: %w (output: %s)", err, string(output))
		}
	}

	// Read and parse report
	reportData, err := os.ReadFile(tmpPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil // No findings
		}
		return nil, fmt.Errorf("failed to read gitleaks report: %w", err)
	}

	if len(reportData) == 0 {
		return nil, nil
	}

	var rawFindings []GitleaksFinding
	if err := json.Unmarshal(reportData, &rawFindings); err != nil {
		return nil, fmt.Errorf("failed to parse gitleaks output: %w", err)
	}

	// Convert to internal format
	findings := make([]store.Finding, 0, len(rawFindings))
	for _, rf := range rawFindings {
		// Hash the secret - never store raw secrets
		secretHash := sha256.Sum256([]byte(rf.Secret))

		// Create redacted preview
		preview := redactSecret(rf.Match)

		// Map severity based on rule patterns
		severity := mapGitleaksSeverity(rf.RuleID, rf.Entropy)

		findings = append(findings, store.Finding{
			Signature:    rf.Fingerprint, // Use gitleaks fingerprint if available
			Scanner:      "gitleaks",
			RuleID:       rf.RuleID,
			Description:  rf.Description,
			FilePath:     rf.File,
			LineNumber:   rf.StartLine,
			SecretHash:   hex.EncodeToString(secretHash[:]),
			MatchPreview: preview,
			Severity:     severity,
		})
	}

	return findings, nil
}

// mapGitleaksSeverity maps gitleaks findings to severity levels
func mapGitleaksSeverity(ruleID string, entropy float64) store.Severity {
	// High-risk patterns
	highRisk := []string{
		"aws-access-key", "aws-secret-key", "github-pat", "github-oauth",
		"gcp-api-key", "azure-storage-key", "private-key", "jwt",
	}

	for _, pattern := range highRisk {
		if strings.Contains(strings.ToLower(ruleID), pattern) {
			if entropy > 4.5 {
				return store.SeverityCritical
			}
			return store.SeverityHigh
		}
	}

	if entropy > 4.0 {
		return store.SeverityMedium
	}

	return store.SeverityLow
}

// ========================================
// Trufflehog Scanner Implementation
// ========================================

// TrufflehogScanner wraps the trufflehog tool
type TrufflehogScanner struct{}

// TrufflehogFinding represents trufflehog JSON output format
type TrufflehogFinding struct {
	SourceMetadata struct {
		Data struct {
			Filesystem struct {
				File string `json:"file"`
				Line int64  `json:"line"`
			} `json:"Filesystem"`
		} `json:"Data"`
	} `json:"SourceMetadata"`
	SourceID       int    `json:"SourceID"`
	SourceType     int    `json:"SourceType"`
	SourceName     string `json:"SourceName"`
	DetectorType   int    `json:"DetectorType"`
	DetectorName   string `json:"DetectorName"`
	DecoderName    string `json:"DecoderName"`
	Verified       bool   `json:"Verified"`
	Raw            string `json:"Raw"`
	RawV2          string `json:"RawV2"`
	Redacted       string `json:"Redacted"`
	ExtraData      map[string]string `json:"ExtraData"`
	StructuredData struct {
		TLSPrivateKey  *string           `json:"TLSPrivateKey"`
		GithubMetadata *string           `json:"GithubMetadata"`
	} `json:"StructuredData"`
}

func (t *TrufflehogScanner) Name() string {
	return "trufflehog"
}

func (t *TrufflehogScanner) Available() bool {
	_, err := exec.LookPath("trufflehog")
	return err == nil
}

func (t *TrufflehogScanner) Scan(ctx context.Context, target string) ([]store.Finding, error) {
	cmd := exec.CommandContext(ctx, "trufflehog",
		"filesystem",
		"--json",
		"--no-update",
		target,
	)

	output, err := cmd.Output()
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// Trufflehog may return non-zero on findings
		if exitErr, ok := err.(*exec.ExitError); ok {
			// Include stderr in error for debugging
			return nil, fmt.Errorf("trufflehog failed (exit %d): %s", exitErr.ExitCode(), string(exitErr.Stderr))
		}
		return nil, fmt.Errorf("trufflehog execution failed: %w", err)
	}

	if len(output) == 0 {
		return nil, nil
	}

	// Trufflehog outputs one JSON object per line
	var findings []store.Finding
	for _, line := range strings.Split(string(output), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		var rf TrufflehogFinding
		if err := json.Unmarshal([]byte(line), &rf); err != nil {
			// Skip malformed lines
			continue
		}

		// Hash the raw secret
		rawSecret := rf.Raw
		if rf.RawV2 != "" {
			rawSecret = rf.RawV2
		}
		secretHash := sha256.Sum256([]byte(rawSecret))

		// Generate signature
		sigData := fmt.Sprintf("trufflehog|%s|%s|%s",
			rf.DetectorName,
			rf.SourceMetadata.Data.Filesystem.File,
			hex.EncodeToString(secretHash[:]),
		)
		sig := sha256.Sum256([]byte(sigData))

		// Determine severity
		severity := store.SeverityMedium
		if rf.Verified {
			severity = store.SeverityCritical
		}

		findings = append(findings, store.Finding{
			Signature:    hex.EncodeToString(sig[:]),
			Scanner:      "trufflehog",
			RuleID:       rf.DetectorName,
			Description:  fmt.Sprintf("%s detected (verified: %t)", rf.DetectorName, rf.Verified),
			FilePath:     rf.SourceMetadata.Data.Filesystem.File,
			LineNumber:   int(rf.SourceMetadata.Data.Filesystem.Line),
			SecretHash:   hex.EncodeToString(secretHash[:]),
			MatchPreview: rf.Redacted,
			Severity:     severity,
		})
	}

	return findings, nil
}

// ========================================
// Helper Functions
// ========================================

// redactSecret creates a safe preview of a secret
func redactSecret(match string) string {
	if len(match) <= 8 {
		return "[REDACTED]"
	}

	// Show first 4 and last 4 characters only
	return match[:4] + "..." + match[len(match)-4:] + " [REDACTED]"
}

// HashContent computes SHA256 of file content for change detection
func HashContent(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:]), nil
}

// HashDirectory computes a combined hash of all files in a directory
func HashDirectory(path string) (string, error) {
	h := sha256.New()

	err := filepath.Walk(path, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		// Skip hidden files and common non-source directories
		name := filepath.Base(p)
		if strings.HasPrefix(name, ".") || name == "node_modules" || name == "vendor" || name == "__pycache__" {
			if info.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		if !info.IsDir() {
			// Hash file path and modification time
			h.Write([]byte(p))
			h.Write([]byte(info.ModTime().String()))
		}
		return nil
	})

	if err != nil {
		return "", err
	}

	return hex.EncodeToString(h.Sum(nil)), nil
}
