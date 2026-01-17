package webhook

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/smtp"
	"strings"
	"time"

	"github.com/yourname/sentrykey-forge/internal/store"
)

// AlertManager handles sending alerts through various channels
type AlertManager struct {
	email   *EmailConfig
	slack   *SlackConfig
	webhook *WebhookConfig
	client  *http.Client
}

// EmailConfig holds email alerting configuration
type EmailConfig struct {
	SMTPHost string
	SMTPPort int
	Username string
	Password string
	From     string
	To       []string
}

// SlackConfig holds Slack alerting configuration
type SlackConfig struct {
	WebhookURL string
	Channel    string
	Username   string
}

// WebhookConfig holds generic webhook configuration
type WebhookConfig struct {
	URL     string
	Headers map[string]string
}

// NewAlertManager creates a new alert manager
func NewAlertManager(email *EmailConfig, slack *SlackConfig, webhook *WebhookConfig) *AlertManager {
	return &AlertManager{
		email:   email,
		slack:   slack,
		webhook: webhook,
		client: &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
			},
		},
	}
}

// AlertPayload represents the data sent in alerts
type AlertPayload struct {
	Timestamp       time.Time        `json:"timestamp"`
	TotalFindings   int              `json:"total_findings"`
	NewFindings     int              `json:"new_findings"`
	CriticalCount   int              `json:"critical_count"`
	HighCount       int              `json:"high_count"`
	TopFindings     []store.Finding  `json:"top_findings"`
	ReportURL       string           `json:"report_url,omitempty"`
}

// SendAlerts sends alerts through all configured channels
func (a *AlertManager) SendAlerts(ctx context.Context, payload *AlertPayload) error {
	var errors []string

	if a.slack != nil && a.slack.WebhookURL != "" {
		if err := a.sendSlack(ctx, payload); err != nil {
			errors = append(errors, fmt.Sprintf("slack: %v", err))
		}
	}

	if a.webhook != nil && a.webhook.URL != "" {
		if err := a.sendWebhook(ctx, payload); err != nil {
			errors = append(errors, fmt.Sprintf("webhook: %v", err))
		}
	}

	if a.email != nil && len(a.email.To) > 0 {
		if err := a.sendEmail(payload); err != nil {
			errors = append(errors, fmt.Sprintf("email: %v", err))
		}
	}

	if len(errors) > 0 {
		return fmt.Errorf("alert errors: %s", strings.Join(errors, "; "))
	}
	return nil
}

// ========================================
// Slack Integration
// ========================================

type slackMessage struct {
	Channel     string            `json:"channel,omitempty"`
	Username    string            `json:"username,omitempty"`
	IconEmoji   string            `json:"icon_emoji,omitempty"`
	Blocks      []slackBlock      `json:"blocks"`
	Attachments []slackAttachment `json:"attachments,omitempty"`
}

type slackBlock struct {
	Type string      `json:"type"`
	Text *slackText  `json:"text,omitempty"`
}

type slackText struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type slackAttachment struct {
	Color  string `json:"color"`
	Blocks []slackBlock `json:"blocks"`
}

func (a *AlertManager) sendSlack(ctx context.Context, payload *AlertPayload) error {
	// Build severity summary
	severitySummary := fmt.Sprintf("*%d* Critical | *%d* High | *%d* New Total",
		payload.CriticalCount, payload.HighCount, payload.NewFindings)

	// Build message blocks
	blocks := []slackBlock{
		{
			Type: "header",
			Text: &slackText{
				Type: "plain_text",
				Text: "🔐 SentryKey Forge Security Alert",
			},
		},
		{
			Type: "section",
			Text: &slackText{
				Type: "mrkdwn",
				Text: severitySummary,
			},
		},
	}

	// Add top findings
	if len(payload.TopFindings) > 0 {
		findingsText := "*Top Findings:*\n"
		for i, f := range payload.TopFindings {
			if i >= 5 {
				break
			}
			emoji := severityEmoji(f.Severity)
			findingsText += fmt.Sprintf("%s `%s` in `%s`\n", emoji, f.RuleID, f.FilePath)
		}

		blocks = append(blocks, slackBlock{
			Type: "section",
			Text: &slackText{
				Type: "mrkdwn",
				Text: findingsText,
			},
		})
	}

	// Add report link if available
	if payload.ReportURL != "" {
		blocks = append(blocks, slackBlock{
			Type: "section",
			Text: &slackText{
				Type: "mrkdwn",
				Text: fmt.Sprintf("<%s|📊 View Full Report>", payload.ReportURL),
			},
		})
	}

	msg := slackMessage{
		Channel:   a.slack.Channel,
		Username:  "SentryKey Forge",
		IconEmoji: ":lock:",
		Blocks:    blocks,
	}

	return a.postJSON(ctx, a.slack.WebhookURL, msg)
}

func severityEmoji(s store.Severity) string {
	switch s {
	case store.SeverityCritical:
		return "🔴"
	case store.SeverityHigh:
		return "🟠"
	case store.SeverityMedium:
		return "🟡"
	default:
		return "🟢"
	}
}

// ========================================
// Generic Webhook
// ========================================

func (a *AlertManager) sendWebhook(ctx context.Context, payload *AlertPayload) error {
	return a.postJSON(ctx, a.webhook.URL, payload)
}

func (a *AlertManager) postJSON(ctx context.Context, url string, data interface{}) error {
	jsonData, err := json.Marshal(data)
	if err != nil {
		return fmt.Errorf("failed to marshal payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(jsonData))
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json")
	
	// Add custom headers for generic webhook
	if a.webhook != nil && a.webhook.Headers != nil {
		for k, v := range a.webhook.Headers {
			req.Header.Set(k, v)
		}
	}

	resp, err := a.client.Do(req)
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("webhook returned status %d: %s", resp.StatusCode, string(body))
	}

	return nil
}

// ========================================
// Email Integration
// ========================================

func (a *AlertManager) sendEmail(payload *AlertPayload) error {
	subject := fmt.Sprintf("🔐 SentryKey Forge Alert: %d New Findings (%d Critical)",
		payload.NewFindings, payload.CriticalCount)

	body := a.buildEmailBody(payload)

	// Build message
	msg := fmt.Sprintf("From: %s\r\n"+
		"To: %s\r\n"+
		"Subject: %s\r\n"+
		"MIME-Version: 1.0\r\n"+
		"Content-Type: text/html; charset=\"utf-8\"\r\n"+
		"\r\n"+
		"%s",
		a.email.From,
		strings.Join(a.email.To, ", "),
		subject,
		body,
	)

	addr := fmt.Sprintf("%s:%d", a.email.SMTPHost, a.email.SMTPPort)
	
	var auth smtp.Auth
	if a.email.Username != "" {
		auth = smtp.PlainAuth("", a.email.Username, a.email.Password, a.email.SMTPHost)
	}

	return smtp.SendMail(addr, auth, a.email.From, a.email.To, []byte(msg))
}

func (a *AlertManager) buildEmailBody(payload *AlertPayload) string {
	var sb strings.Builder

	sb.WriteString(`<!DOCTYPE html>
<html>
<head>
<style>
body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #f8fafc; padding: 20px; }
.container { max-width: 600px; margin: 0 auto; background: white; border-radius: 8px; padding: 24px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }
h1 { font-size: 24px; color: #1e293b; margin-bottom: 16px; }
.stats { display: flex; gap: 16px; margin-bottom: 24px; }
.stat { text-align: center; padding: 16px; border-radius: 8px; flex: 1; }
.stat-critical { background: #fef2f2; color: #dc2626; }
.stat-high { background: #fff7ed; color: #ea580c; }
.stat-new { background: #eff6ff; color: #2563eb; }
.stat-value { font-size: 32px; font-weight: 700; }
.stat-label { font-size: 12px; text-transform: uppercase; opacity: 0.8; }
.finding { border-left: 4px solid #64748b; padding: 12px 16px; margin-bottom: 12px; background: #f8fafc; }
.finding.critical { border-left-color: #dc2626; }
.finding.high { border-left-color: #ea580c; }
.finding-title { font-weight: 600; margin-bottom: 4px; }
.finding-path { font-family: monospace; font-size: 14px; color: #64748b; }
</style>
</head>
<body>
<div class="container">
<h1>🔐 SentryKey Forge Security Alert</h1>
<div class="stats">
<div class="stat stat-critical"><div class="stat-value">`)
	sb.WriteString(fmt.Sprintf("%d", payload.CriticalCount))
	sb.WriteString(`</div><div class="stat-label">Critical</div></div>
<div class="stat stat-high"><div class="stat-value">`)
	sb.WriteString(fmt.Sprintf("%d", payload.HighCount))
	sb.WriteString(`</div><div class="stat-label">High</div></div>
<div class="stat stat-new"><div class="stat-value">`)
	sb.WriteString(fmt.Sprintf("%d", payload.NewFindings))
	sb.WriteString(`</div><div class="stat-label">New</div></div>
</div>
<h2>Top Findings</h2>`)

	for i, f := range payload.TopFindings {
		if i >= 10 {
			break
		}
		severityClass := strings.ToLower(string(f.Severity))
		sb.WriteString(fmt.Sprintf(`<div class="finding %s">
<div class="finding-title">%s</div>
<div class="finding-path">%s:%d</div>
</div>`, severityClass, f.RuleID, f.FilePath, f.LineNumber))
	}

	if payload.ReportURL != "" {
		sb.WriteString(fmt.Sprintf(`<p><a href="%s">View Full Report →</a></p>`, payload.ReportURL))
	}

	sb.WriteString(`</div></body></html>`)
	return sb.String()
}
