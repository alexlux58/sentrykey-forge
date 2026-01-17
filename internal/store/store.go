package store

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

// Severity levels for findings
type Severity string

const (
	SeverityLow      Severity = "LOW"
	SeverityMedium   Severity = "MEDIUM"
	SeverityHigh     Severity = "HIGH"
	SeverityCritical Severity = "CRITICAL"
)

// Status represents the lifecycle state of a finding
type Status string

const (
	StatusNew     Status = "new"
	StatusKnown   Status = "known"
	StatusIgnored Status = "ignored"
	StatusFixed   Status = "fixed"
)

// Finding represents a detected secret or security issue
type Finding struct {
	Signature     string    `json:"signature"`
	SourceID      string    `json:"source_id"`
	Scanner       string    `json:"scanner"`
	RuleID        string    `json:"rule_id"`
	Description   string    `json:"description"`
	FilePath      string    `json:"file_path"`
	LineNumber    int       `json:"line_number"`
	SecretHash    string    `json:"secret_hash"` // SHA256 of the secret, not the secret itself
	MatchPreview  string    `json:"match_preview"` // Redacted preview
	Severity      Severity  `json:"severity"`
	Status        Status    `json:"status"`
	FirstSeenAt   time.Time `json:"first_seen_at"`
	LastSeenAt    time.Time `json:"last_seen_at"`
	AIAnalysis    string    `json:"ai_analysis,omitempty"`
	Metadata      string    `json:"metadata,omitempty"` // JSON blob for extra scanner-specific data
}

// Resource tracks scanned resources for incremental scanning
type Resource struct {
	SourceID      string    `json:"source_id"`
	ETag          string    `json:"etag"`
	LastModified  time.Time `json:"last_modified"`
	ContentHash   string    `json:"content_hash"`
	LastScannedAt time.Time `json:"last_scanned_at"`
}

// Metrics tracks scanning statistics
type Metrics struct {
	TotalScans        int64
	TotalFindings     int64
	NewFindings       int64
	DuplicatesSkipped int64
	ScanDuration      time.Duration
}

// Store handles all database operations with thread-safe access
type Store struct {
	db            *sql.DB
	encryptionKey []byte
	mu            sync.RWMutex
	metrics       Metrics
}

// NewStore creates a new database store
func NewStore(dbPath string, encryptSecrets bool) (*Store, error) {
	db, err := sql.Open("sqlite3", dbPath+"?_journal_mode=WAL&_busy_timeout=5000")
	if err != nil {
		return nil, fmt.Errorf("failed to open database: %w", err)
	}

	// Set connection pool settings
	db.SetMaxOpenConns(1) // SQLite performs best with single writer
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(time.Hour)

	s := &Store{db: db}

	// Load encryption key if needed
	if encryptSecrets {
		key := os.Getenv("FORGE_DB_ENCRYPTION_KEY")
		if key == "" {
			return nil, errors.New("FORGE_DB_ENCRYPTION_KEY required when encrypt_secrets is enabled")
		}
		// Derive a 32-byte key from the provided key
		hash := sha256.Sum256([]byte(key))
		s.encryptionKey = hash[:]
	}

	if err := s.migrate(); err != nil {
		return nil, fmt.Errorf("database migration failed: %w", err)
	}

	return s, nil
}

// migrate creates/updates the database schema
func (s *Store) migrate() error {
	schema := `
	PRAGMA journal_mode=WAL;
	PRAGMA foreign_keys=ON;

	CREATE TABLE IF NOT EXISTS schema_version (
		version INTEGER PRIMARY KEY,
		applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
	);

	CREATE TABLE IF NOT EXISTS resources (
		source_id TEXT PRIMARY KEY,
		etag TEXT,
		last_modified TIMESTAMP,
		content_hash TEXT,
		last_scanned_at TIMESTAMP
	);

	CREATE TABLE IF NOT EXISTS findings (
		signature TEXT PRIMARY KEY,
		source_id TEXT NOT NULL,
		scanner TEXT NOT NULL,
		rule_id TEXT,
		description TEXT,
		file_path TEXT,
		line_number INTEGER,
		secret_hash TEXT,
		match_preview TEXT,
		severity TEXT DEFAULT 'MEDIUM',
		status TEXT DEFAULT 'new',
		first_seen_at TIMESTAMP NOT NULL,
		last_seen_at TIMESTAMP NOT NULL,
		ai_analysis TEXT,
		metadata TEXT,
		FOREIGN KEY (source_id) REFERENCES resources(source_id) ON DELETE CASCADE
	);

	CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);
	CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
	CREATE INDEX IF NOT EXISTS idx_findings_source ON findings(source_id);
	CREATE INDEX IF NOT EXISTS idx_findings_scanner ON findings(scanner);
	CREATE INDEX IF NOT EXISTS idx_findings_last_seen ON findings(last_seen_at);

	CREATE TABLE IF NOT EXISTS scan_history (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		started_at TIMESTAMP NOT NULL,
		completed_at TIMESTAMP,
		targets_scanned INTEGER,
		findings_new INTEGER,
		findings_known INTEGER,
		status TEXT,
		error_message TEXT
	);

	CREATE TABLE IF NOT EXISTS ai_request_log (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		requested_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		finding_signature TEXT,
		tokens_used INTEGER,
		success BOOLEAN
	);
	`

	_, err := s.db.Exec(schema)
	return err
}

// Close closes the database connection
func (s *Store) Close() error {
	return s.db.Close()
}

// UpsertResource creates or updates a resource record
func (s *Store) UpsertResource(ctx context.Context, r *Resource) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	query := `
	INSERT INTO resources (source_id, etag, last_modified, content_hash, last_scanned_at)
	VALUES (?, ?, ?, ?, ?)
	ON CONFLICT(source_id) DO UPDATE SET
		etag = excluded.etag,
		last_modified = excluded.last_modified,
		content_hash = excluded.content_hash,
		last_scanned_at = excluded.last_scanned_at
	`

	_, err := s.db.ExecContext(ctx, query, r.SourceID, r.ETag, r.LastModified, r.ContentHash, r.LastScannedAt)
	return err
}

// GetResource retrieves a resource by source ID
func (s *Store) GetResource(ctx context.Context, sourceID string) (*Resource, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var r Resource
	err := s.db.QueryRowContext(ctx, `
		SELECT source_id, etag, last_modified, content_hash, last_scanned_at
		FROM resources WHERE source_id = ?
	`, sourceID).Scan(&r.SourceID, &r.ETag, &r.LastModified, &r.ContentHash, &r.LastScannedAt)

	if err == sql.ErrNoRows {
		return nil, nil
	}
	return &r, err
}

// ShouldScan checks if a resource needs to be scanned based on content hash
func (s *Store) ShouldScan(ctx context.Context, sourceID, contentHash string) (bool, error) {
	r, err := s.GetResource(ctx, sourceID)
	if err != nil {
		return true, err
	}
	if r == nil {
		return true, nil
	}
	return r.ContentHash != contentHash, nil
}

// DeduplicateFinding checks if a finding is new and upserts it
// Returns: isNew (bool), error
func (s *Store) DeduplicateFinding(ctx context.Context, f *Finding) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Generate signature if not provided
	if f.Signature == "" {
		f.Signature = s.generateSignature(f)
	}

	// Encrypt sensitive data if configured
	matchPreview := f.MatchPreview
	if s.encryptionKey != nil && matchPreview != "" {
		encrypted, err := s.encrypt(matchPreview)
		if err != nil {
			return false, fmt.Errorf("failed to encrypt match preview: %w", err)
		}
		matchPreview = encrypted
	}

	now := time.Now()

	// Check if exists
	var existingStatus string
	err := s.db.QueryRowContext(ctx,
		"SELECT status FROM findings WHERE signature = ?",
		f.Signature,
	).Scan(&existingStatus)

	if err == sql.ErrNoRows {
		// New finding - insert it
		_, err = s.db.ExecContext(ctx, `
			INSERT INTO findings (
				signature, source_id, scanner, rule_id, description,
				file_path, line_number, secret_hash, match_preview,
				severity, status, first_seen_at, last_seen_at, metadata
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'new', ?, ?, ?)
		`, f.Signature, f.SourceID, f.Scanner, f.RuleID, f.Description,
			f.FilePath, f.LineNumber, f.SecretHash, matchPreview,
			f.Severity, now, now, f.Metadata)

		if err != nil {
			return false, fmt.Errorf("failed to insert finding: %w", err)
		}

		s.metrics.NewFindings++
		s.metrics.TotalFindings++
		return true, nil
	}

	if err != nil {
		return false, fmt.Errorf("failed to check finding: %w", err)
	}

	// Existing finding - update last_seen
	newStatus := StatusKnown
	if existingStatus == string(StatusFixed) {
		// Re-introduced! Mark as new again
		newStatus = StatusNew
		s.metrics.NewFindings++
	} else {
		s.metrics.DuplicatesSkipped++
	}

	_, err = s.db.ExecContext(ctx, `
		UPDATE findings SET last_seen_at = ?, status = ? WHERE signature = ?
	`, now, newStatus, f.Signature)

	return newStatus == StatusNew, err
}

// generateSignature creates a deterministic signature for a finding
func (s *Store) generateSignature(f *Finding) string {
	data := fmt.Sprintf("%s|%s|%s|%s|%s",
		f.Scanner,
		f.RuleID,
		f.FilePath,
		f.SecretHash,
		f.SourceID,
	)
	hash := sha256.Sum256([]byte(data))
	return hex.EncodeToString(hash[:])
}

// encrypt encrypts a string using AES-GCM
func (s *Store) encrypt(plaintext string) (string, error) {
	block, err := aes.NewCipher(s.encryptionKey)
	if err != nil {
		return "", err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}

	ciphertext := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

// decrypt decrypts a string using AES-GCM
func (s *Store) decrypt(ciphertext string) (string, error) {
	data, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		return "", err
	}

	block, err := aes.NewCipher(s.encryptionKey)
	if err != nil {
		return "", err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	if len(data) < gcm.NonceSize() {
		return "", errors.New("ciphertext too short")
	}

	nonce, cipherData := data[:gcm.NonceSize()], data[gcm.NonceSize():]
	plaintext, err := gcm.Open(nil, nonce, cipherData, nil)
	if err != nil {
		return "", err
	}

	return string(plaintext), nil
}

// GetNewFindings retrieves all findings with status 'new'
func (s *Store) GetNewFindings(ctx context.Context) ([]Finding, error) {
	return s.GetFindingsByStatus(ctx, StatusNew)
}

// GetFindingsByStatus retrieves findings filtered by status
func (s *Store) GetFindingsByStatus(ctx context.Context, status Status) ([]Finding, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	rows, err := s.db.QueryContext(ctx, `
		SELECT signature, source_id, scanner, rule_id, description,
			   file_path, line_number, secret_hash, match_preview,
			   severity, status, first_seen_at, last_seen_at, ai_analysis, metadata
		FROM findings WHERE status = ?
		ORDER BY severity DESC, last_seen_at DESC
	`, status)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	return s.scanFindings(rows)
}

// GetAllFindings retrieves all findings
func (s *Store) GetAllFindings(ctx context.Context) ([]Finding, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	rows, err := s.db.QueryContext(ctx, `
		SELECT signature, source_id, scanner, rule_id, description,
			   file_path, line_number, secret_hash, match_preview,
			   severity, status, first_seen_at, last_seen_at, ai_analysis, metadata
		FROM findings
		ORDER BY 
			CASE severity 
				WHEN 'CRITICAL' THEN 1 
				WHEN 'HIGH' THEN 2 
				WHEN 'MEDIUM' THEN 3 
				WHEN 'LOW' THEN 4 
			END,
			last_seen_at DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	return s.scanFindings(rows)
}

func (s *Store) scanFindings(rows *sql.Rows) ([]Finding, error) {
	var findings []Finding
	for rows.Next() {
		var f Finding
		var aiAnalysis, metadata sql.NullString

		err := rows.Scan(
			&f.Signature, &f.SourceID, &f.Scanner, &f.RuleID, &f.Description,
			&f.FilePath, &f.LineNumber, &f.SecretHash, &f.MatchPreview,
			&f.Severity, &f.Status, &f.FirstSeenAt, &f.LastSeenAt, &aiAnalysis, &metadata,
		)
		if err != nil {
			return nil, err
		}

		if aiAnalysis.Valid {
			f.AIAnalysis = aiAnalysis.String
		}
		if metadata.Valid {
			f.Metadata = metadata.String
		}

		// Decrypt match preview if encrypted
		if s.encryptionKey != nil && f.MatchPreview != "" {
			decrypted, err := s.decrypt(f.MatchPreview)
			if err == nil {
				f.MatchPreview = decrypted
			}
		}

		findings = append(findings, f)
	}

	return findings, rows.Err()
}

// UpdateFindingStatus updates the status of a finding
func (s *Store) UpdateFindingStatus(ctx context.Context, signature string, status Status) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	_, err := s.db.ExecContext(ctx,
		"UPDATE findings SET status = ? WHERE signature = ?",
		status, signature,
	)
	return err
}

// UpdateFindingAIAnalysis updates the AI analysis for a finding
func (s *Store) UpdateFindingAIAnalysis(ctx context.Context, signature, analysis string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	_, err := s.db.ExecContext(ctx,
		"UPDATE findings SET ai_analysis = ? WHERE signature = ?",
		analysis, signature,
	)
	return err
}

// GetAIRequestCount returns the number of AI requests made today
func (s *Store) GetAIRequestCount(ctx context.Context) (int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var count int
	err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM ai_request_log 
		WHERE DATE(requested_at) = DATE('now')
	`).Scan(&count)
	return count, err
}

// LogAIRequest records an AI API request
func (s *Store) LogAIRequest(ctx context.Context, findingSignature string, tokensUsed int, success bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO ai_request_log (finding_signature, tokens_used, success)
		VALUES (?, ?, ?)
	`, findingSignature, tokensUsed, success)
	return err
}

// RecordScanStart records the start of a scan
func (s *Store) RecordScanStart(ctx context.Context) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	result, err := s.db.ExecContext(ctx, `
		INSERT INTO scan_history (started_at, status) VALUES (?, 'running')
	`, time.Now())
	if err != nil {
		return 0, err
	}
	return result.LastInsertId()
}

// RecordScanComplete records the completion of a scan
func (s *Store) RecordScanComplete(ctx context.Context, scanID int64, targetsScanned, newFindings, knownFindings int, errMsg string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	status := "completed"
	if errMsg != "" {
		status = "failed"
	}

	_, err := s.db.ExecContext(ctx, `
		UPDATE scan_history SET 
			completed_at = ?, 
			targets_scanned = ?,
			findings_new = ?,
			findings_known = ?,
			status = ?,
			error_message = ?
		WHERE id = ?
	`, time.Now(), targetsScanned, newFindings, knownFindings, status, errMsg, scanID)
	return err
}

// GetMetrics returns current scanning metrics
func (s *Store) GetMetrics() Metrics {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.metrics
}

// ResetMetrics resets the metrics counters
func (s *Store) ResetMetrics() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.metrics = Metrics{}
}

// CleanupOldFindings removes findings older than retentionDays that are fixed
func (s *Store) CleanupOldFindings(ctx context.Context, retentionDays int) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	result, err := s.db.ExecContext(ctx, `
		DELETE FROM findings 
		WHERE status = 'fixed' 
		AND last_seen_at < datetime('now', '-' || ? || ' days')
	`, retentionDays)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}
