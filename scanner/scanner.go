package scanner

import (
	"bufio"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ============================================================
// Shield Engine — Scanner Architecture
// scanner/scanner.go — Core scanning logic & interfaces
// ============================================================

// Verdict represents the outcome of a file scan.
type Verdict string

const (
	VerdictMalicious Verdict = "MALICIOUS"
	VerdictClean     Verdict = "CLEAN"
	VerdictError     Verdict = "ERROR"
)

// Detection holds information about a specific threat found in a file.
type Detection struct {
	Engine     string  // e.g. "Hash", "YARA"
	Type       string  // e.g. "SHA256", "Rule"
	Value      string  // e.g. the matching hash or rule name
	ThreatName string
	Verdict    Verdict
}

// ScanResult holds the full result of scanning a single file across all engines.
type ScanResult struct {
	FilePath   string
	MD5        string
	SHA1       string
	SHA256     string
	Detections []Detection
	Detected   bool
	Verdict    Verdict
	ScanTime   time.Duration
	Error      error
}

// ScanContext provides shared access to file data to minimize disk I/O.
type ScanContext struct {
	Path string
	Info os.FileInfo
	Data []byte // First 1-2MB of the file for quick scanning
}

// Detector is the interface that all scanning engines must implement.
type Detector interface {
	Scan(ctx *ScanContext) ([]Detection, error)
	Name() string
}

// HashDetector implements the Detector interface for hash-based scanning.
type HashDetector struct {
	db *SignatureDB
}

func NewHashDetector(db *SignatureDB) *HashDetector {
	return &HashDetector{db: db}
}

func (d *HashDetector) Name() string {
	return "Shield Hash Engine"
}

func (d *HashDetector) Scan(ctx *ScanContext) ([]Detection, error) {
	md5sum, sha1sum, sha256sum, err := hashFromData(ctx.Data)
	if err != nil {
		return nil, err
	}

	var detections []Detection
	candidates := []struct {
		hashType string
		value    string
	}{
		{"SHA256", sha256sum},
		{"SHA1", sha1sum},
		{"MD5", md5sum},
	}

	for _, c := range candidates {
		if sig, found := d.db.Lookup(c.value); found {
			detections = append(detections, Detection{
				Engine:     "Hash",
				Type:       c.hashType,
				Value:      c.value,
				ThreatName: sig.ThreatName,
				Verdict:    VerdictMalicious,
			})
		}
	}

	return detections, nil
}

func hashFromData(data []byte) (md5sum, sha1sum, sha256sum string, err error) {
	hMD5 := md5.New()
	hSHA1 := sha1.New()
	hSHA256 := sha256.New()

	hMD5.Write(data)
	hSHA1.Write(data)
	hSHA256.Write(data)

	return hex.EncodeToString(hMD5.Sum(nil)), hex.EncodeToString(hSHA1.Sum(nil)), hex.EncodeToString(hSHA256.Sum(nil)), nil
}

// Signature represents a single entry in the hash database.
type Signature struct {
	HashType   string // "SHA256", "SHA1", "MD5"
	Hash       string
	ThreatName string
}

// SignatureDB holds all loaded signatures, indexed by hash value for fast lookup.
type SignatureDB struct {
	entries map[string]Signature // key: lowercase hash value
}

// LoadSignatures reads the pipe-delimited hashes.txt file into a SignatureDB.
func LoadSignatures(path string) (*SignatureDB, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("could not open signature database: %w", err)
	}
	defer f.Close()

	db := &SignatureDB{entries: make(map[string]Signature)}
	scanner := bufio.NewScanner(f)
	lineNum := 0

	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		parts := strings.SplitN(line, "|", 3)
		if len(parts) != 3 {
			continue
		}

		sig := Signature{
			HashType:   strings.ToUpper(strings.TrimSpace(parts[0])),
			Hash:       strings.ToLower(strings.TrimSpace(parts[1])),
			ThreatName: strings.TrimSpace(parts[2]),
		}
		db.entries[sig.Hash] = sig
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("error reading signature database: %w", err)
	}

	return db, nil
}

// Lookup checks whether a given hash (any type) is in the database.
func (db *SignatureDB) Lookup(hashValue string) (Signature, bool) {
	sig, found := db.entries[strings.ToLower(hashValue)]
	return sig, found
}

// Count returns the number of signatures loaded.
func (db *SignatureDB) Count() int {
	return len(db.entries)
}

// AddSignature appends a new signature to the database file.
func AddSignature(dbPath, hashType, hashValue, threatName string) error {
	f, err := os.OpenFile(dbPath, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0644)
	if err != nil {
		return fmt.Errorf("could not open signature database for writing: %w", err)
	}
	defer f.Close()

	line := fmt.Sprintf("%s|%s|%s\n",
		strings.ToUpper(hashType),
		strings.ToLower(hashValue),
		threatName,
	)
	_, err = f.WriteString(line)
	return err
}

// hashFile computes SHA-256, SHA-1, and MD5 of a file in a single pass.
func hashFile(path string) (md5sum, sha1sum, sha256sum string, err error) {
	f, err := os.Open(path)
	if err != nil {
		return "", "", "", fmt.Errorf("could not open file: %w", err)
	}
	defer f.Close()

	hMD5 := md5.New()
	hSHA1 := sha1.New()
	hSHA256 := sha256.New()

	multi := io.MultiWriter(hMD5, hSHA1, hSHA256)
	if _, err := io.Copy(multi, f); err != nil {
		return "", "", "", fmt.Errorf("could not hash file: %w", err)
	}

	return hex.EncodeToString(hMD5.Sum(nil)), hex.EncodeToString(hSHA1.Sum(nil)), hex.EncodeToString(hSHA256.Sum(nil)), nil
}
func ScanFile(path string, detectors []Detector) ScanResult {
	start := time.Now()
	info, err := os.Stat(path)
	if err != nil {
		return ScanResult{FilePath: path, Verdict: VerdictError, Error: err, ScanTime: time.Since(start)}
	}

	// Read file once for shared context
	data, err := os.ReadFile(path)
	if err != nil {
		return ScanResult{FilePath: path, Verdict: VerdictError, Error: err, ScanTime: time.Since(start)}
	}

	ctx := &ScanContext{
		Path: path,
		Info: info,
		Data: data,
	}

	result := ScanResult{
		FilePath: path,
		Verdict:  VerdictClean,
	}

	// Compute hashes for result struct using shared data
	md5sum, sha1sum, sha256sum, _ := hashFromData(data)
	result.MD5 = md5sum
	result.SHA1 = sha1sum
	result.SHA256 = sha256sum

	for _, d := range detectors {
		detections, err := d.Scan(ctx)
		if err != nil {
			// We log the error but continue with other detectors
			continue
		}
		if len(detections) > 0 {
			result.Detected = true
			result.Detections = append(result.Detections, detections...)
			result.Verdict = VerdictMalicious
		}
	}

	result.ScanTime = time.Since(start)
	return result
}

// ScanDirectory recursively scans all files in a directory using multiple detectors.
func ScanDirectory(root string, detectors []Detector) []ScanResult {
	var results []ScanResult

	filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			results = append(results, ScanResult{FilePath: path, Verdict: VerdictError, Error: err})
			return nil
		}
		if info.IsDir() {
			return nil
		}
		results = append(results, ScanFile(path, detectors))
		return nil
	})

	return results
}
