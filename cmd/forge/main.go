package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/yourname/sentrykey-forge/internal/ai"
	"github.com/yourname/sentrykey-forge/internal/config"
	"github.com/yourname/sentrykey-forge/internal/reporting"
	"github.com/yourname/sentrykey-forge/internal/scanner"
	"github.com/yourname/sentrykey-forge/internal/store"
	"github.com/yourname/sentrykey-forge/internal/webhook"
)

const version = "1.0.0"

func main() {
	// Parse command line flags
	configPath := flag.String("config", "configs/config.yaml", "Path to configuration file")
	showVersion := flag.Bool("version", false, "Show version and exit")
	demoMode := flag.Bool("demo", false, "Run in demo mode with test data")
	dryRun := flag.Bool("dry-run", false, "Scan but don't save findings or send alerts")
	flag.Parse()

	if *showVersion {
		fmt.Printf("SentryKey Forge v%s\n", version)
		os.Exit(0)
	}

	// Setup logging
	log.SetFlags(log.Ldate | log.Ltime | log.Lshortfile)
	log.Printf("🔐 SentryKey Forge v%s starting...", version)

	// Load configuration
	cfg, err := config.LoadConfig(*configPath)
	if err != nil {
		log.Fatalf("❌ Failed to load config: %v", err)
	}

	// Create context with signal handling for graceful shutdown
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		sig := <-sigChan
		log.Printf("⚠️  Received signal %v, initiating graceful shutdown...", sig)
		cancel()
	}()

	// Run the scan
	if err := run(ctx, cfg, *demoMode, *dryRun); err != nil {
		if ctx.Err() != nil {
			log.Printf("⚠️  Scan interrupted: %v", err)
			os.Exit(130) // Standard exit code for SIGINT
		}
		log.Fatalf("❌ Scan failed: %v", err)
	}

	log.Println("✅ Scan completed successfully")
}

func run(ctx context.Context, cfg *config.Config, demoMode, dryRun bool) error {
	startTime := time.Now()

	// Initialize database
	var db *store.Store
	var err error
	
	if !dryRun {
		db, err = store.NewStore(cfg.Database.Path, cfg.Database.EncryptSecrets)
		if err != nil {
			return fmt.Errorf("failed to initialize database: %w", err)
		}
		defer db.Close()
		db.ResetMetrics()
	}

	// Record scan start
	var scanID int64
	if db != nil {
		scanID, _ = db.RecordScanStart(ctx)
	}

	// Initialize scanner manager
	scanMgr, err := scanner.NewManager(
		cfg.Scanning.Scanners,
		cfg.Scanning.Concurrency,
		cfg.Scanning.Timeout,
	)
	if err != nil {
		return fmt.Errorf("failed to initialize scanners: %w", err)
	}

	// Set allowlist
	if err := scanMgr.SetAllowlist(
		cfg.Allowlist.Paths,
		cfg.Allowlist.Strings,
		cfg.Allowlist.Rules,
	); err != nil {
		return fmt.Errorf("failed to configure allowlist: %w", err)
	}

	// Check scanner availability
	availability := scanMgr.CheckAvailability()
	availableCount := 0
	for scanner, available := range availability {
		if available {
			log.Printf("✓ Scanner available: %s", scanner)
			availableCount++
		} else {
			log.Printf("⚠ Scanner not available: %s", scanner)
		}
	}
	if availableCount == 0 {
		return fmt.Errorf("no scanners available")
	}

	// Build target list
	targets := buildTargetList(cfg, demoMode)
	if len(targets) == 0 {
		return fmt.Errorf("no targets configured")
	}
	log.Printf("📋 Scanning %d targets...", len(targets))

	// Run scans
	results := scanMgr.ScanTargets(ctx, targets)

	// Process results
	var allFindings []store.Finding
	var newFindings []store.Finding
	targetErrors := 0

	for _, result := range results {
		// Check for context cancellation
		if ctx.Err() != nil {
			break
		}

		if result.Error != nil {
			log.Printf("⚠️  Error scanning %s: %v", result.Target, result.Error)
			targetErrors++
			continue
		}

		log.Printf("📁 %s: found %d findings in %v", result.Target, len(result.Findings), result.Duration)

		for _, finding := range result.Findings {
			if db != nil {
				isNew, err := db.DeduplicateFinding(ctx, &finding)
				if err != nil {
					log.Printf("⚠️  DB error for finding: %v", err)
					continue
				}

				if isNew {
					newFindings = append(newFindings, finding)
				}
			} else {
				// Dry run - treat all as new
				newFindings = append(newFindings, finding)
			}
			allFindings = append(allFindings, finding)
		}
	}

	// AI Triage for new findings
	if cfg.AI.Enabled && len(newFindings) > 0 {
		if err := runAITriage(ctx, cfg, db, newFindings); err != nil {
			log.Printf("⚠️  AI triage error: %v", err)
		}
	}

	// Get final metrics
	var metrics store.Metrics
	if db != nil {
		metrics = db.GetMetrics()
	}

	scanDuration := time.Since(startTime)

	// Generate reports
	if len(allFindings) > 0 || len(newFindings) > 0 {
		reportData := &reporting.ReportData{
			GeneratedAt:    time.Now(),
			ScanDuration:   scanDuration,
			TotalFindings:  len(allFindings),
			NewFindings:    len(newFindings),
			Findings:       allFindings,
			DedupeSavings:  metrics.DuplicatesSkipped,
			TargetsScanned: len(targets),
		}

		reporter, err := reporting.NewReporter(
			cfg.Reporting.OutputDir,
			cfg.Reporting.Formats,
			cfg.Reporting.IncludeFixed,
		)
		if err != nil {
			return fmt.Errorf("failed to initialize reporter: %w", err)
		}

		outputFiles, err := reporter.Generate(reportData)
		if err != nil {
			return fmt.Errorf("failed to generate reports: %w", err)
		}

		for _, f := range outputFiles {
			log.Printf("📊 Report generated: %s", f)
		}

		// Send alerts if there are new findings
		if len(newFindings) > 0 && !dryRun {
			if err := sendAlerts(ctx, cfg, reportData, newFindings); err != nil {
				log.Printf("⚠️  Alert error: %v", err)
			}
		}
	}

	// Record scan completion
	if db != nil {
		errMsg := ""
		if targetErrors > 0 {
			errMsg = fmt.Sprintf("%d targets had errors", targetErrors)
		}
		db.RecordScanComplete(ctx, scanID, len(targets), len(newFindings), int(metrics.DuplicatesSkipped), errMsg)
	}

	// Print summary
	log.Println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
	log.Printf("📊 Scan Summary:")
	log.Printf("   Targets scanned: %d", len(targets))
	log.Printf("   Total findings: %d", len(allFindings))
	log.Printf("   New findings: %d", len(newFindings))
	log.Printf("   Duplicates skipped: %d", metrics.DuplicatesSkipped)
	log.Printf("   Duration: %v", scanDuration)
	log.Println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")

	return nil
}

func buildTargetList(cfg *config.Config, demoMode bool) []string {
	if demoMode {
		// Use test data directory for demo mode
		return []string{"./test_data"}
	}

	var targets []string
	for _, repo := range cfg.Targets.Repos {
		// Resolve path
		path := repo.Path
		if !filepath.IsAbs(path) {
			absPath, err := filepath.Abs(path)
			if err == nil {
				path = absPath
			}
		}

		// Verify path exists
		if _, err := os.Stat(path); err == nil {
			targets = append(targets, path)
		} else {
			log.Printf("⚠️  Target path not found: %s", path)
		}
	}
	return targets
}

func runAITriage(ctx context.Context, cfg *config.Config, db *store.Store, findings []store.Finding) error {
	apiKey := cfg.GetAPIKey()
	if apiKey == "" {
		log.Printf("⚠️  AI API key not configured, skipping triage")
		return nil
	}

	client, err := ai.NewClient(ai.ClientConfig{
		Provider:         ai.Provider(cfg.AI.Provider),
		APIKey:           apiKey,
		Model:            cfg.AI.Model,
		MaxDailyRequests: cfg.AI.MaxDailyRequests,
		Timeout:          cfg.AI.Timeout,
	})
	if err != nil {
		return fmt.Errorf("failed to create AI client: %w", err)
	}

	// Check remaining requests
	remaining := client.GetRemainingRequests()
	if remaining == 0 {
		log.Printf("⚠️  Daily AI request limit reached")
		return nil
	}

	log.Printf("🤖 Running AI triage on %d new findings (remaining requests: %d)...", len(findings), remaining)

	triaged := 0
	for i := range findings {
		if ctx.Err() != nil {
			break
		}

		// Only triage high/critical severity findings to conserve API calls
		if findings[i].Severity != store.SeverityCritical && findings[i].Severity != store.SeverityHigh {
			continue
		}

		result, err := client.Triage(ctx, &findings[i])
		if err != nil {
			log.Printf("⚠️  AI triage failed for %s: %v", findings[i].Signature[:8], err)
			continue
		}

		// Update finding with AI analysis
		analysis := fmt.Sprintf("Risk: %s (%.0f%% confidence) - %s. Action: %s",
			result.RiskLevel,
			result.Confidence*100,
			result.Explanation,
			result.Recommended,
		)
		findings[i].AIAnalysis = analysis

		if db != nil {
			if err := db.UpdateFindingAIAnalysis(ctx, findings[i].Signature, analysis); err != nil {
				log.Printf("⚠️  Failed to save AI analysis: %v", err)
			}
			db.LogAIRequest(ctx, findings[i].Signature, result.TokensUsed, true)
		}

		triaged++
		log.Printf("   🤖 %s → %s (%s)", findings[i].RuleID, result.RiskLevel, result.Explanation)

		// Check if we've hit the limit
		if client.GetRemainingRequests() == 0 {
			log.Printf("⚠️  Daily AI request limit reached after %d triages", triaged)
			break
		}
	}

	return nil
}

func sendAlerts(ctx context.Context, cfg *config.Config, reportData *reporting.ReportData, newFindings []store.Finding) error {
	// Build alert configs
	var emailCfg *webhook.EmailConfig
	if cfg.Alerting.Email.Enabled && len(cfg.Alerting.Email.To) > 0 {
		emailCfg = &webhook.EmailConfig{
			SMTPHost: cfg.Alerting.Email.SMTPHost,
			SMTPPort: cfg.Alerting.Email.SMTPPort,
			Username: os.Getenv("EMAIL_SMTP_USER"),
			Password: os.Getenv("EMAIL_SMTP_PASS"),
			From:     cfg.Alerting.Email.From,
			To:       cfg.Alerting.Email.To,
		}
	}

	var slackCfg *webhook.SlackConfig
	if cfg.Alerting.Slack.Enabled && cfg.Alerting.Slack.WebhookURL != "" {
		slackCfg = &webhook.SlackConfig{
			WebhookURL: cfg.Alerting.Slack.WebhookURL,
			Channel:    cfg.Alerting.Slack.Channel,
		}
	}

	var webhookCfg *webhook.WebhookConfig
	if cfg.Alerting.Webhook.Enabled && cfg.Alerting.Webhook.URL != "" {
		webhookCfg = &webhook.WebhookConfig{
			URL:     cfg.Alerting.Webhook.URL,
			Headers: cfg.Alerting.Webhook.Headers,
		}
	}

	// Skip if no alerting configured
	if emailCfg == nil && slackCfg == nil && webhookCfg == nil {
		return nil
	}

	alertMgr := webhook.NewAlertManager(emailCfg, slackCfg, webhookCfg)

	payload := &webhook.AlertPayload{
		Timestamp:     time.Now(),
		TotalFindings: reportData.TotalFindings,
		NewFindings:   reportData.NewFindings,
		CriticalCount: reportData.CriticalCount,
		HighCount:     reportData.HighCount,
		TopFindings:   newFindings,
	}

	// Limit top findings
	if len(payload.TopFindings) > 10 {
		payload.TopFindings = payload.TopFindings[:10]
	}

	log.Printf("📤 Sending alerts...")
	return alertMgr.SendAlerts(ctx, payload)
}
