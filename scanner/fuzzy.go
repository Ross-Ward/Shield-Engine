package scanner

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
)

// FuzzyDetector implements similarity-based detection using locality-sensitive hashing.
type FuzzyDetector struct {
	signatures []FuzzySignature
	Threshold  int // 0-100 similarity score
}

type FuzzySignature struct {
	Hash       string
	ThreatName string
}

func NewFuzzyDetector(dbPath string) (*FuzzyDetector, error) {
	d := &FuzzyDetector{Threshold: 75}
	if err := d.loadSignatures(dbPath); err != nil {
		return nil, err
	}
	return d, nil
}

func (d *FuzzyDetector) Name() string {
	return "Shield Fuzzy Engine"
}

func (d *FuzzyDetector) Scan(ctx *ScanContext) ([]Detection, error) {
	currentHash := ComputeFuzzyHashFromData(ctx.Data)

	var detections []Detection
	for _, sig := range d.signatures {
		score := CompareFuzzyHashes(currentHash, sig.Hash)
		if score >= d.Threshold {
			detections = append(detections, Detection{
				Engine:     "Fuzzy",
				Type:       "Similarity",
				Value:      fmt.Sprintf("%d%% match", score),
				ThreatName: sig.ThreatName,
				Verdict:    VerdictMalicious,
			})
		}
	}

	return detections, nil
}

func (d *FuzzyDetector) loadSignatures(path string) error {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // No fuzzy DB yet
		}
		return err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "|", 2)
		if len(parts) == 2 {
			d.signatures = append(d.signatures, FuzzySignature{
				Hash:       parts[0],
				ThreatName: parts[1],
			})
		}
	}
	return scanner.Err()
}

// ComputeFuzzyHashFromData implements a simplified piecewise hashing algorithm.
func ComputeFuzzyHashFromData(data []byte) string {
	if len(data) == 0 {
		return "EMPTY"
	}

	const trigger = 0x3F // Trigger point for chunks

	var rolling uint32
	var pieceHash uint32
	var signature strings.Builder
	
	for _, b := range data {
		// Update rolling hash (simplified)
		rolling = (rolling << 1) + uint32(b)
		pieceHash = (pieceHash * 31) + uint32(b)

		if (rolling & trigger) == trigger {
			// Append current piece hash as a base64-like character
			char := byte('A' + (pieceHash % 64))
			signature.WriteByte(char)
			pieceHash = 0
		}
	}

	if signature.Len() == 0 {
		return "SMALL"
	}
	return signature.String()
}

// CompareFuzzyHashes calculates similarity score (0-100) using Levenshtein distance.
func CompareFuzzyHashes(h1, h2 string) int {
	if h1 == h2 {
		return 100
	}
	if len(h1) == 0 || len(h2) == 0 {
		return 0
	}

	dist := levenshtein(h1, h2)
	maxLen := len(h1)
	if len(h2) > maxLen {
		maxLen = len(h2)
	}

	return 100 - (dist * 100 / maxLen)
}

func levenshtein(s1, s2 string) int {
	d := make([][]int, len(s1)+1)
	for i := range d {
		d[i] = make([]int, len(s2)+1)
		d[i][0] = i
	}
	for j := range d[0] {
		d[0][j] = j
	}

	for i := 1; i <= len(s1); i++ {
		for j := 1; j <= len(s2); j++ {
			cost := 1
			if s1[i-1] == s2[j-1] {
				cost = 0
			}
			d[i][j] = min(d[i-1][j]+1, min(d[i][j-1]+1, d[i-1][j-1]+cost))
		}
	}
	return d[len(s1)][len(s2)]
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
