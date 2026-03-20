package scanner

import (
	"fmt"
	"io"
	"math"
	"os"
)

// FileEntropyDetector implements the Detector interface for file-wide entropy analysis.
type FileEntropyDetector struct {
	MaliciousThreshold float64
	SuspiciousThreshold float64
}

func NewFileEntropyDetector() *FileEntropyDetector {
	return &FileEntropyDetector{
		MaliciousThreshold:  7.5,
		SuspiciousThreshold: 6.5,
	}
}

func (d *FileEntropyDetector) Name() string {
	return "Shield Entropy Engine"
}

func (d *FileEntropyDetector) Scan(ctx *ScanContext) ([]Detection, error) {
	// 1. Global Entropy
	entropy := calculateEntropyFromData(ctx.Data)

	var detections []Detection
	if entropy > d.MaliciousThreshold {
		detections = append(detections, Detection{
			Engine:     "Entropy",
			Type:       "FileEntropy",
			Value:      fmt.Sprintf("%.2f", entropy),
			ThreatName: "Highly Probable Packed/Encrypted Payload",
			Verdict:    VerdictMalicious,
		})
	}

	// 2. Sliding Window Entropy (New Improved Heuristic)
	// We scan the file in 4KB windows to find high-entropy "blobs"
	windowDetections := d.scanSlidingWindow(ctx.Data)
	detections = append(detections, windowDetections...)

	return detections, nil
}

func (d *FileEntropyDetector) scanSlidingWindow(data []byte) []Detection {
	const windowSize = 4096
	var detections []Detection

	for i := 0; i+windowSize <= len(data); i += windowSize {
		e := calculateBytesEntropy(data[i : i+windowSize])
		if e > 7.8 { // Very high threshold for small windows to avoid FPs
			detections = append(detections, Detection{
				Engine:     "Entropy",
				Type:       "SlidingWindow",
				Value:      fmt.Sprintf("Higher Entropy Blob at offset %d: %.2f", i, e),
				ThreatName: "Suspicious High-Entropy Data Blob Detected",
				Verdict:    VerdictMalicious,
			})
			break // One detection per file is enough for this engine
		}
	}
	return detections
}

// calculateFileEntropy calculates the Shannon entropy of the entire file.
func calculateFileEntropy(path string) (float64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	counts := make([]int, 256)
	var total int64

	buf := make([]byte, 32*1024) // 32KB buffer
	for {
		n, err := f.Read(buf)
		if n > 0 {
			for i := 0; i < n; i++ {
				counts[buf[i]]++
			}
			total += int64(n)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return 0, err
		}
	}

	if total == 0 {
		return 0, nil
	}

	return calculateEntropyFromCounts(counts, total), nil
}

func calculateBytesEntropy(data []byte) float64 {
	counts := make([]int, 256)
	for _, b := range data {
		counts[b]++
	}
	return calculateEntropyFromCounts(counts, int64(len(data)))
}

func calculateEntropyFromCounts(counts []int, total int64) float64 {
	var entropy float64
	for _, count := range counts {
		if count == 0 {
			continue
		}
		p := float64(count) / float64(total)
		entropy -= p * math.Log2(p)
	}
	return entropy
}
