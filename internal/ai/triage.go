package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/yourname/sentrykey-forge/internal/store"
)

// Provider defines supported AI providers
type Provider string

const (
	ProviderOpenAI    Provider = "openai"
	ProviderAnthropic Provider = "anthropic"
)

// TriageResult contains the AI analysis result
type TriageResult struct {
	RiskLevel   string `json:"risk_level"`   // "LOW", "MEDIUM", "HIGH", "CRITICAL"
	Confidence  float64 `json:"confidence"`   // 0.0 - 1.0
	Explanation string `json:"explanation"`
	Recommended string `json:"recommended_action"`
	TokensUsed  int    `json:"tokens_used"`
}

// Client handles AI API interactions with rate limiting and safety controls
type Client struct {
	provider         Provider
	apiKey           string
	model            string
	maxDailyRequests int
	timeout          time.Duration
	httpClient       *http.Client

	mu           sync.Mutex
	requestCount int
	lastReset    time.Time
}

// ClientConfig holds configuration for the AI client
type ClientConfig struct {
	Provider         Provider
	APIKey           string
	Model            string
	MaxDailyRequests int
	Timeout          time.Duration
}

// NewClient creates a new AI client with rate limiting
func NewClient(cfg ClientConfig) (*Client, error) {
	if cfg.APIKey == "" {
		return nil, errors.New("API key is required")
	}

	if cfg.MaxDailyRequests <= 0 {
		cfg.MaxDailyRequests = 50
	}

	if cfg.Timeout <= 0 {
		cfg.Timeout = 30 * time.Second
	}

	// Set default model based on provider
	if cfg.Model == "" {
		switch cfg.Provider {
		case ProviderAnthropic:
			cfg.Model = "claude-sonnet-4-20250514"
		default:
			cfg.Model = "gpt-4o-mini"
		}
	}

	return &Client{
		provider:         cfg.Provider,
		apiKey:           cfg.APIKey,
		model:            cfg.Model,
		maxDailyRequests: cfg.MaxDailyRequests,
		timeout:          cfg.Timeout,
		httpClient:       &http.Client{Timeout: cfg.Timeout},
		lastReset:        time.Now(),
	}, nil
}

// Triage analyzes a finding and returns risk assessment
func (c *Client) Triage(ctx context.Context, finding *store.Finding) (*TriageResult, error) {
	// Check rate limit
	if !c.acquireRequest() {
		return nil, errors.New("daily AI request limit exceeded")
	}

	// CRITICAL: Redact the finding before sending to AI
	redactedContext := c.prepareContext(finding)

	prompt := c.buildPrompt(redactedContext)

	var result *TriageResult
	var err error

	switch c.provider {
	case ProviderAnthropic:
		result, err = c.callAnthropic(ctx, prompt)
	default:
		result, err = c.callOpenAI(ctx, prompt)
	}

	if err != nil {
		return nil, err
	}

	return result, nil
}

// acquireRequest checks and updates rate limit
func (c *Client) acquireRequest() bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	// Reset counter if new day
	now := time.Now()
	if now.Day() != c.lastReset.Day() || now.Sub(c.lastReset) > 24*time.Hour {
		c.requestCount = 0
		c.lastReset = now
	}

	if c.requestCount >= c.maxDailyRequests {
		return false
	}

	c.requestCount++
	return true
}

// GetRemainingRequests returns the number of remaining daily requests
func (c *Client) GetRemainingRequests() int {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := time.Now()
	if now.Day() != c.lastReset.Day() || now.Sub(c.lastReset) > 24*time.Hour {
		return c.maxDailyRequests
	}

	return c.maxDailyRequests - c.requestCount
}

// prepareContext creates a redacted, safe context for AI analysis
func (c *Client) prepareContext(f *store.Finding) map[string]interface{} {
	return map[string]interface{}{
		"scanner":      f.Scanner,
		"rule_id":      f.RuleID,
		"description":  f.Description,
		"file_path":    redactFilePath(f.FilePath),
		"severity":     f.Severity,
		"line_number":  f.LineNumber,
		// NEVER send actual secrets or secret hashes to AI
		"pattern_type": categorizeSecretType(f.RuleID, f.Description),
	}
}

// redactFilePath removes potentially sensitive path components
func redactFilePath(path string) string {
	// Remove absolute path prefixes
	path = strings.TrimPrefix(path, "/home/")
	path = strings.TrimPrefix(path, "/Users/")

	// Redact username-like path components
	parts := strings.Split(path, "/")
	if len(parts) > 0 {
		// First component after home is usually username
		parts[0] = "[USER]"
	}

	return strings.Join(parts, "/")
}

// categorizeSecretType extracts the type of secret without revealing content
func categorizeSecretType(ruleID, description string) string {
	desc := strings.ToLower(ruleID + " " + description)

	categories := map[string][]string{
		"cloud_credential": {"aws", "gcp", "azure", "cloud"},
		"api_key":          {"api-key", "api_key", "apikey"},
		"auth_token":       {"token", "bearer", "oauth", "jwt"},
		"private_key":      {"private-key", "private_key", "rsa", "ssh"},
		"database":         {"database", "db_", "postgres", "mysql", "mongo"},
		"generic_secret":   {"password", "secret", "credential"},
	}

	for category, patterns := range categories {
		for _, pattern := range patterns {
			if strings.Contains(desc, pattern) {
				return category
			}
		}
	}

	return "unknown"
}

func (c *Client) buildPrompt(context map[string]interface{}) string {
	return fmt.Sprintf(`Analyze this security finding and assess the risk level.

Finding Details:
- Scanner: %s
- Rule: %s  
- Description: %s
- File: %s
- Secret Type: %s
- Initial Severity: %s

Based on the pattern type, file location, and rule, assess:
1. Is this likely a real secret or a false positive (test data, example, placeholder)?
2. What is the actual risk level: LOW, MEDIUM, HIGH, or CRITICAL?
3. What action should be taken?

Respond in JSON format:
{
  "risk_level": "LOW|MEDIUM|HIGH|CRITICAL",
  "confidence": 0.0-1.0,
  "explanation": "Brief explanation of the assessment",
  "recommended_action": "Specific action to take"
}`,
		context["scanner"],
		context["rule_id"],
		context["description"],
		context["file_path"],
		context["pattern_type"],
		context["severity"],
	)
}

// OpenAI API types
type openAIRequest struct {
	Model       string          `json:"model"`
	Messages    []openAIMessage `json:"messages"`
	MaxTokens   int             `json:"max_tokens"`
	Temperature float64         `json:"temperature"`
}

type openAIMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type openAIResponse struct {
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
	Usage struct {
		TotalTokens int `json:"total_tokens"`
	} `json:"usage"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

func (c *Client) callOpenAI(ctx context.Context, prompt string) (*TriageResult, error) {
	reqBody := openAIRequest{
		Model: c.model,
		Messages: []openAIMessage{
			{Role: "system", Content: "You are a security analyst specializing in secret detection and triage. Respond only with valid JSON."},
			{Role: "user", Content: prompt},
		},
		MaxTokens:   500,
		Temperature: 0.1,
	}

	jsonBody, err := json.Marshal(reqBody)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, "POST", "https://api.openai.com/v1/chat/completions", bytes.NewReader(jsonBody))
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.apiKey)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("API request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}

	var openAIResp openAIResponse
	if err := json.Unmarshal(body, &openAIResp); err != nil {
		return nil, fmt.Errorf("failed to parse response: %w", err)
	}

	if openAIResp.Error != nil {
		return nil, fmt.Errorf("OpenAI API error: %s", openAIResp.Error.Message)
	}

	if len(openAIResp.Choices) == 0 {
		return nil, errors.New("no response from OpenAI")
	}

	return parseTriageResponse(openAIResp.Choices[0].Message.Content, openAIResp.Usage.TotalTokens)
}

// Anthropic API types
type anthropicRequest struct {
	Model     string             `json:"model"`
	MaxTokens int                `json:"max_tokens"`
	Messages  []anthropicMessage `json:"messages"`
}

type anthropicMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type anthropicResponse struct {
	Content []struct {
		Text string `json:"text"`
	} `json:"content"`
	Usage struct {
		InputTokens  int `json:"input_tokens"`
		OutputTokens int `json:"output_tokens"`
	} `json:"usage"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

func (c *Client) callAnthropic(ctx context.Context, prompt string) (*TriageResult, error) {
	reqBody := anthropicRequest{
		Model:     c.model,
		MaxTokens: 500,
		Messages: []anthropicMessage{
			{Role: "user", Content: prompt + "\n\nRespond only with valid JSON, no other text."},
		},
	}

	jsonBody, err := json.Marshal(reqBody)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, "POST", "https://api.anthropic.com/v1/messages", bytes.NewReader(jsonBody))
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-api-key", c.apiKey)
	req.Header.Set("anthropic-version", "2023-06-01")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("API request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}

	var anthropicResp anthropicResponse
	if err := json.Unmarshal(body, &anthropicResp); err != nil {
		return nil, fmt.Errorf("failed to parse response: %w", err)
	}

	if anthropicResp.Error != nil {
		return nil, fmt.Errorf("Anthropic API error: %s", anthropicResp.Error.Message)
	}

	if len(anthropicResp.Content) == 0 {
		return nil, errors.New("no response from Anthropic")
	}

	totalTokens := anthropicResp.Usage.InputTokens + anthropicResp.Usage.OutputTokens
	return parseTriageResponse(anthropicResp.Content[0].Text, totalTokens)
}

// parseTriageResponse extracts the JSON result from AI response
func parseTriageResponse(content string, tokensUsed int) (*TriageResult, error) {
	// Clean the response - remove markdown code blocks if present
	content = strings.TrimSpace(content)
	content = strings.TrimPrefix(content, "```json")
	content = strings.TrimPrefix(content, "```")
	content = strings.TrimSuffix(content, "```")
	content = strings.TrimSpace(content)

	// Try to extract JSON from the response
	jsonRegex := regexp.MustCompile(`\{[^{}]*\}`)
	matches := jsonRegex.FindString(content)
	if matches != "" {
		content = matches
	}

	var result TriageResult
	if err := json.Unmarshal([]byte(content), &result); err != nil {
		// Return a default result on parse failure
		return &TriageResult{
			RiskLevel:   "MEDIUM",
			Confidence:  0.5,
			Explanation: "Failed to parse AI response: " + content,
			Recommended: "Manual review required",
			TokensUsed:  tokensUsed,
		}, nil
	}

	result.TokensUsed = tokensUsed
	return &result, nil
}

// MockClient provides a mock AI client for testing
type MockClient struct {
	responses map[string]*TriageResult
}

// NewMockClient creates a mock client for testing
func NewMockClient() *MockClient {
	return &MockClient{
		responses: map[string]*TriageResult{
			"test": {
				RiskLevel:   "LOW",
				Confidence:  0.95,
				Explanation: "Context indicates test/example data",
				Recommended: "Safe to ignore",
			},
			"aws": {
				RiskLevel:   "HIGH",
				Confidence:  0.85,
				Explanation: "AWS credential pattern detected",
				Recommended: "Rotate key immediately and audit access logs",
			},
		},
	}
}

// Triage provides mock responses based on finding patterns
func (m *MockClient) Triage(ctx context.Context, finding *store.Finding) (*TriageResult, error) {
	// Check for test patterns
	lowerPath := strings.ToLower(finding.FilePath)
	lowerDesc := strings.ToLower(finding.Description)

	if strings.Contains(lowerPath, "test") || strings.Contains(lowerPath, "fixture") ||
		strings.Contains(lowerPath, "example") || strings.Contains(lowerDesc, "example") {
		return m.responses["test"], nil
	}

	if strings.Contains(lowerDesc, "aws") {
		return m.responses["aws"], nil
	}

	// Default response
	return &TriageResult{
		RiskLevel:   "MEDIUM",
		Confidence:  0.7,
		Explanation: "Pattern requires manual review",
		Recommended: "Review finding and determine if rotation is needed",
		TokensUsed:  0,
	}, nil
}
