package reporting

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/yourname/sentrykey-forge/internal/store"
)

// Reporter generates reports in various formats
type Reporter struct {
	outputDir    string
	formats      []string
	includeFixed bool
}

// NewReporter creates a new reporter
func NewReporter(outputDir string, formats []string, includeFixed bool) (*Reporter, error) {
	// Ensure output directory exists
	if err := os.MkdirAll(outputDir, 0755); err != nil {
		return nil, fmt.Errorf("failed to create output directory: %w", err)
	}

	return &Reporter{
		outputDir:    outputDir,
		formats:      formats,
		includeFixed: includeFixed,
	}, nil
}

// ReportData contains all data needed for report generation
type ReportData struct {
	GeneratedAt     time.Time
	ScanDuration    time.Duration
	TotalFindings   int
	NewFindings     int
	KnownFindings   int
	FixedFindings   int
	CriticalCount   int
	HighCount       int
	MediumCount     int
	LowCount        int
	Findings        []store.Finding
	ScannerStats    map[string]int
	DedupeSavings   int64
	TargetsScanned  int
}

// Generate creates reports in all configured formats
func (r *Reporter) Generate(data *ReportData) ([]string, error) {
	// Filter findings if needed
	if !r.includeFixed {
		filtered := make([]store.Finding, 0)
		for _, f := range data.Findings {
			if f.Status != store.StatusFixed {
				filtered = append(filtered, f)
			}
		}
		data.Findings = filtered
	}

	// Sort findings by severity
	sort.Slice(data.Findings, func(i, j int) bool {
		return severityRank(data.Findings[i].Severity) < severityRank(data.Findings[j].Severity)
	})

	// Calculate stats
	data.calculateStats()

	// Generate timestamp-based filename prefix
	timestamp := time.Now().Format("2006-01-02")
	var outputFiles []string

	for _, format := range r.formats {
		var err error
		var outputPath string

		switch strings.ToLower(format) {
		case "json":
			outputPath, err = r.generateJSON(data, timestamp)
		case "html":
			outputPath, err = r.generateHTML(data, timestamp)
		case "sarif":
			outputPath, err = r.generateSARIF(data, timestamp)
		case "csv":
			outputPath, err = r.generateCSV(data, timestamp)
		default:
			continue
		}

		if err != nil {
			return outputFiles, fmt.Errorf("failed to generate %s report: %w", format, err)
		}
		outputFiles = append(outputFiles, outputPath)
	}

	return outputFiles, nil
}

func (d *ReportData) calculateStats() {
	d.ScannerStats = make(map[string]int)

	for _, f := range d.Findings {
		// Count by severity
		switch f.Severity {
		case store.SeverityCritical:
			d.CriticalCount++
		case store.SeverityHigh:
			d.HighCount++
		case store.SeverityMedium:
			d.MediumCount++
		case store.SeverityLow:
			d.LowCount++
		}

		// Count by status
		switch f.Status {
		case store.StatusNew:
			d.NewFindings++
		case store.StatusKnown:
			d.KnownFindings++
		case store.StatusFixed:
			d.FixedFindings++
		}

		// Count by scanner
		d.ScannerStats[f.Scanner]++
	}

	d.TotalFindings = len(d.Findings)
}

func severityRank(s store.Severity) int {
	switch s {
	case store.SeverityCritical:
		return 0
	case store.SeverityHigh:
		return 1
	case store.SeverityMedium:
		return 2
	default:
		return 3
	}
}

// ========================================
// JSON Report
// ========================================

func (r *Reporter) generateJSON(data *ReportData, timestamp string) (string, error) {
	outputPath := filepath.Join(r.outputDir, fmt.Sprintf("findings_%s.json", timestamp))

	report := struct {
		Metadata struct {
			GeneratedAt    string `json:"generated_at"`
			ScanDuration   string `json:"scan_duration"`
			TargetsScanned int    `json:"targets_scanned"`
			DedupeSavings  int64  `json:"dedupe_savings"`
		} `json:"metadata"`
		Summary struct {
			Total    int            `json:"total"`
			New      int            `json:"new"`
			Known    int            `json:"known"`
			Fixed    int            `json:"fixed"`
			Critical int            `json:"critical"`
			High     int            `json:"high"`
			Medium   int            `json:"medium"`
			Low      int            `json:"low"`
			Scanners map[string]int `json:"by_scanner"`
		} `json:"summary"`
		Findings []store.Finding `json:"findings"`
	}{}

	report.Metadata.GeneratedAt = data.GeneratedAt.Format(time.RFC3339)
	report.Metadata.ScanDuration = data.ScanDuration.String()
	report.Metadata.TargetsScanned = data.TargetsScanned
	report.Metadata.DedupeSavings = data.DedupeSavings

	report.Summary.Total = data.TotalFindings
	report.Summary.New = data.NewFindings
	report.Summary.Known = data.KnownFindings
	report.Summary.Fixed = data.FixedFindings
	report.Summary.Critical = data.CriticalCount
	report.Summary.High = data.HighCount
	report.Summary.Medium = data.MediumCount
	report.Summary.Low = data.LowCount
	report.Summary.Scanners = data.ScannerStats

	report.Findings = data.Findings

	file, err := os.Create(outputPath)
	if err != nil {
		return "", err
	}
	defer file.Close()

	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(report); err != nil {
		return "", err
	}

	return outputPath, nil
}

// ========================================
// SARIF Report (GitHub/GitLab compatible)
// ========================================

type sarifReport struct {
	Version string      `json:"version"`
	Schema  string      `json:"$schema"`
	Runs    []sarifRun  `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name            string      `json:"name"`
	Version         string      `json:"version"`
	InformationURI  string      `json:"informationUri"`
	Rules           []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string            `json:"id"`
	Name             string            `json:"name"`
	ShortDescription sarifDescription  `json:"shortDescription"`
	DefaultConfig    sarifDefaultConfig `json:"defaultConfiguration"`
}

type sarifDescription struct {
	Text string `json:"text"`
}

type sarifDefaultConfig struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID    string           `json:"ruleId"`
	Level     string           `json:"level"`
	Message   sarifDescription `json:"message"`
	Locations []sarifLocation  `json:"locations"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           sarifRegion           `json:"region"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

func (r *Reporter) generateSARIF(data *ReportData, timestamp string) (string, error) {
	outputPath := filepath.Join(r.outputDir, fmt.Sprintf("findings_%s.sarif", timestamp))

	// Collect unique rules
	ruleMap := make(map[string]sarifRule)
	for _, f := range data.Findings {
		if _, exists := ruleMap[f.RuleID]; !exists {
			ruleMap[f.RuleID] = sarifRule{
				ID:   f.RuleID,
				Name: f.RuleID,
				ShortDescription: sarifDescription{
					Text: f.Description,
				},
				DefaultConfig: sarifDefaultConfig{
					Level: severityToSARIF(f.Severity),
				},
			}
		}
	}

	rules := make([]sarifRule, 0, len(ruleMap))
	for _, rule := range ruleMap {
		rules = append(rules, rule)
	}

	// Build results
	results := make([]sarifResult, 0, len(data.Findings))
	for _, f := range data.Findings {
		results = append(results, sarifResult{
			RuleID: f.RuleID,
			Level:  severityToSARIF(f.Severity),
			Message: sarifDescription{
				Text: f.Description,
			},
			Locations: []sarifLocation{
				{
					PhysicalLocation: sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{
							URI: f.FilePath,
						},
						Region: sarifRegion{
							StartLine: f.LineNumber,
						},
					},
				},
			},
		})
	}

	report := sarifReport{
		Version: "2.1.0",
		Schema:  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           "SentryKey Forge",
						Version:        "1.0.0",
						InformationURI: "https://github.com/yourname/sentrykey-forge",
						Rules:          rules,
					},
				},
				Results: results,
			},
		},
	}

	file, err := os.Create(outputPath)
	if err != nil {
		return "", err
	}
	defer file.Close()

	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(report); err != nil {
		return "", err
	}

	return outputPath, nil
}

func severityToSARIF(s store.Severity) string {
	switch s {
	case store.SeverityCritical, store.SeverityHigh:
		return "error"
	case store.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

// ========================================
// CSV Report
// ========================================

func (r *Reporter) generateCSV(data *ReportData, timestamp string) (string, error) {
	outputPath := filepath.Join(r.outputDir, fmt.Sprintf("findings_%s.csv", timestamp))

	file, err := os.Create(outputPath)
	if err != nil {
		return "", err
	}
	defer file.Close()

	writer := csv.NewWriter(file)
	defer writer.Flush()

	// Write header
	header := []string{
		"Signature", "Scanner", "Rule ID", "Severity", "Status",
		"File Path", "Line", "Description", "First Seen", "Last Seen",
	}
	if err := writer.Write(header); err != nil {
		return "", err
	}

	// Write findings
	for _, f := range data.Findings {
		record := []string{
			f.Signature,
			f.Scanner,
			f.RuleID,
			string(f.Severity),
			string(f.Status),
			f.FilePath,
			fmt.Sprintf("%d", f.LineNumber),
			f.Description,
			f.FirstSeenAt.Format(time.RFC3339),
			f.LastSeenAt.Format(time.RFC3339),
		}
		if err := writer.Write(record); err != nil {
			return "", err
		}
	}

	return outputPath, nil
}

// ========================================
// HTML Report
// ========================================

const htmlTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SentryKey Forge Security Report</title>
    <style>
        :root {
            --bg-primary: #0f172a;
            --bg-secondary: #1e293b;
            --bg-card: #334155;
            --text-primary: #f8fafc;
            --text-secondary: #94a3b8;
            --accent-critical: #ef4444;
            --accent-high: #f97316;
            --accent-medium: #eab308;
            --accent-low: #22c55e;
            --accent-blue: #3b82f6;
            --border: #475569;
        }
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            background: var(--bg-primary);
            color: var(--text-primary);
            line-height: 1.6;
            padding: 2rem;
        }
        .container { max-width: 1400px; margin: 0 auto; }
        header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 2rem;
            padding-bottom: 1rem;
            border-bottom: 1px solid var(--border);
        }
        h1 { font-size: 1.75rem; font-weight: 600; }
        .meta { color: var(--text-secondary); font-size: 0.875rem; }
        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 1rem;
            margin-bottom: 2rem;
        }
        .stat-card {
            background: var(--bg-secondary);
            border-radius: 0.75rem;
            padding: 1.5rem;
            border: 1px solid var(--border);
        }
        .stat-value {
            font-size: 2.5rem;
            font-weight: 700;
            line-height: 1.2;
        }
        .stat-label {
            color: var(--text-secondary);
            font-size: 0.875rem;
            margin-top: 0.25rem;
        }
        .stat-critical .stat-value { color: var(--accent-critical); }
        .stat-high .stat-value { color: var(--accent-high); }
        .stat-medium .stat-value { color: var(--accent-medium); }
        .stat-low .stat-value { color: var(--accent-low); }
        .findings-section { margin-top: 2rem; }
        .section-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 1rem;
        }
        h2 { font-size: 1.25rem; font-weight: 600; }
        .finding {
            background: var(--bg-secondary);
            border-radius: 0.75rem;
            padding: 1.25rem;
            margin-bottom: 0.75rem;
            border-left: 4px solid var(--border);
            transition: transform 0.1s ease;
        }
        .finding:hover { transform: translateX(4px); }
        .finding.critical { border-left-color: var(--accent-critical); }
        .finding.high { border-left-color: var(--accent-high); }
        .finding.medium { border-left-color: var(--accent-medium); }
        .finding.low { border-left-color: var(--accent-low); }
        .finding-header {
            display: flex;
            justify-content: space-between;
            align-items: flex-start;
            margin-bottom: 0.5rem;
        }
        .finding-title {
            font-weight: 600;
            font-size: 1rem;
        }
        .badges { display: flex; gap: 0.5rem; }
        .badge {
            font-size: 0.75rem;
            padding: 0.25rem 0.5rem;
            border-radius: 0.25rem;
            font-weight: 500;
        }
        .badge-critical { background: var(--accent-critical); color: white; }
        .badge-high { background: var(--accent-high); color: white; }
        .badge-medium { background: var(--accent-medium); color: black; }
        .badge-low { background: var(--accent-low); color: white; }
        .badge-new { background: var(--accent-blue); color: white; }
        .badge-scanner { background: var(--bg-card); color: var(--text-secondary); }
        .finding-path {
            font-family: 'Fira Code', 'Consolas', monospace;
            font-size: 0.875rem;
            color: var(--text-secondary);
            margin-bottom: 0.5rem;
        }
        .finding-description {
            font-size: 0.875rem;
            color: var(--text-secondary);
        }
        .ai-analysis {
            margin-top: 0.75rem;
            padding: 0.75rem;
            background: var(--bg-card);
            border-radius: 0.5rem;
            font-size: 0.875rem;
        }
        .ai-label {
            font-weight: 600;
            color: var(--accent-blue);
            margin-bottom: 0.25rem;
        }
        .empty-state {
            text-align: center;
            padding: 3rem;
            color: var(--text-secondary);
        }
        .savings-banner {
            background: linear-gradient(135deg, #059669, #10b981);
            border-radius: 0.75rem;
            padding: 1rem 1.5rem;
            margin-bottom: 2rem;
            display: flex;
            align-items: center;
            gap: 1rem;
        }
        .savings-icon { font-size: 2rem; }
        .savings-text { font-weight: 600; }
        .savings-sub { font-size: 0.875rem; opacity: 0.9; }
    </style>
</head>
<body>
    <div class="container">
        <header>
            <div>
                <h1>🔐 SentryKey Forge Security Report</h1>
                <div class="meta">Generated: {{.GeneratedAt.Format "2006-01-02 15:04:05 MST"}} | Duration: {{.ScanDuration}} | Targets: {{.TargetsScanned}}</div>
            </div>
        </header>

        {{if gt .DedupeSavings 0}}
        <div class="savings-banner">
            <div class="savings-icon">✨</div>
            <div>
                <div class="savings-text">Deduplication saved {{.DedupeSavings}} redundant alerts</div>
                <div class="savings-sub">Focus on what matters - unique security findings only</div>
            </div>
        </div>
        {{end}}

        <div class="stats-grid">
            <div class="stat-card stat-critical">
                <div class="stat-value">{{.CriticalCount}}</div>
                <div class="stat-label">Critical</div>
            </div>
            <div class="stat-card stat-high">
                <div class="stat-value">{{.HighCount}}</div>
                <div class="stat-label">High</div>
            </div>
            <div class="stat-card stat-medium">
                <div class="stat-value">{{.MediumCount}}</div>
                <div class="stat-label">Medium</div>
            </div>
            <div class="stat-card stat-low">
                <div class="stat-value">{{.LowCount}}</div>
                <div class="stat-label">Low</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{{.NewFindings}}</div>
                <div class="stat-label">New Findings</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{{.TotalFindings}}</div>
                <div class="stat-label">Total Active</div>
            </div>
        </div>

        <div class="findings-section">
            <div class="section-header">
                <h2>Security Findings</h2>
            </div>
            
            {{if eq (len .Findings) 0}}
            <div class="empty-state">
                <p>🎉 No security findings detected!</p>
            </div>
            {{else}}
            {{range .Findings}}
            <div class="finding {{.Severity | lower}}">
                <div class="finding-header">
                    <span class="finding-title">{{.RuleID}}</span>
                    <div class="badges">
                        <span class="badge badge-{{.Severity | lower}}">{{.Severity}}</span>
                        {{if eq .Status "new"}}<span class="badge badge-new">NEW</span>{{end}}
                        <span class="badge badge-scanner">{{.Scanner}}</span>
                    </div>
                </div>
                <div class="finding-path">{{.FilePath}}:{{.LineNumber}}</div>
                <div class="finding-description">{{.Description}}</div>
                {{if .AIAnalysis}}
                <div class="ai-analysis">
                    <div class="ai-label">🤖 AI Analysis</div>
                    {{.AIAnalysis}}
                </div>
                {{end}}
            </div>
            {{end}}
            {{end}}
        </div>
    </div>
</body>
</html>`

func (r *Reporter) generateHTML(data *ReportData, timestamp string) (string, error) {
	outputPath := filepath.Join(r.outputDir, fmt.Sprintf("report_%s.html", timestamp))

	// Create template with helper functions
	funcMap := template.FuncMap{
		"lower": strings.ToLower,
	}

	tmpl, err := template.New("report").Funcs(funcMap).Parse(htmlTemplate)
	if err != nil {
		return "", fmt.Errorf("failed to parse HTML template: %w", err)
	}

	file, err := os.Create(outputPath)
	if err != nil {
		return "", err
	}
	defer file.Close()

	if err := tmpl.Execute(file, data); err != nil {
		return "", fmt.Errorf("failed to execute template: %w", err)
	}

	return outputPath, nil
}
