package scanner

import (
	"bytes"
	"debug/pe"
	"fmt"
	"math"
	"os"
	"strings"
)

// PEDetector implements the Detector interface for PE-specific heuristics.
type PEDetector struct{}

func NewPEDetector() *PEDetector {
	return &PEDetector{}
}

func (d *PEDetector) Name() string {
	return "Shield PE Heuristic Engine"
}

func (d *PEDetector) Scan(ctx *ScanContext) ([]Detection, error) {
	f, err := pe.NewFile(bytes.NewReader(ctx.Data))
	if err != nil {
		// Not a PE file or error parsing it
		return nil, nil
	}
	defer f.Close()

	var detections []Detection

	// 1. Analyze Section Names & Entropy
	var lastSectionEnd uint32
	for _, sec := range f.Sections {
		// Tracking end of sections for overlay detection
		sectionEnd := sec.Offset + sec.Size
		if sectionEnd > lastSectionEnd {
			lastSectionEnd = sectionEnd
		}

		// Entropy calculation
		entropy, err := calculateEntropyFromSection(sec)
		if err == nil && entropy > 7.2 {
			detections = append(detections, Detection{
				Engine:     "PE-Heuristic",
				Type:       "HighEntropy",
				Value:      fmt.Sprintf("Section %s: %.2f", sec.Name, entropy),
				ThreatName: "Likely Packed/Encrypted Section",
				Verdict:    VerdictMalicious,
			})
		}

		// Known suspicious section names
		suspiciousNames := []string{"UPX0", "UPX1", "UPX2", "ASPack", ".aspack", "MEW"}
		for _, sus := range suspiciousNames {
			if strings.Contains(strings.ToUpper(sec.Name), strings.ToUpper(sus)) {
				detections = append(detections, Detection{
					Engine:     "PE-Heuristic",
					Type:       "SuspiciousSection",
					Value:      sec.Name,
					ThreatName: fmt.Sprintf("Common Packer Signature Found: %s", sus),
					Verdict:    VerdictMalicious,
				})
			}
		}
	}

	// 2. Overlay Detection
	if uint32(len(ctx.Data)) > lastSectionEnd+1024 { // Allow 1KB slack
		detections = append(detections, Detection{
			Engine:     "PE-Heuristic",
			Type:       "Overlay",
			Value:      fmt.Sprintf("%d bytes", uint32(len(ctx.Data))-lastSectionEnd),
			ThreatName: "Hidden Data (Overlay) Detected",
			Verdict:    VerdictMalicious,
		})
	}

	// 3. Import (IAT) Analysis
	riskAPIs := map[string]string{
		"CreateRemoteThread": "Process Injection",
		"VirtualAllocEx":    "Memory Manipulation",
		"WriteProcessMemory": "Process Hollowing",
		"SetWindowsHookEx":   "Keylogging/Hooking",
		"IsDebuggerPresent":  "Anti-Debugging",
		"CheckRemoteDebuggerPresent": "Anti-Debugging",
	}

	imports, _ := f.ImportedSymbols()
	for _, imp := range imports {
		for api, risk := range riskAPIs {
			if strings.Contains(imp, api) {
				detections = append(detections, Detection{
					Engine:     "PE-Heuristic",
					Type:       "SuspiciousAPI",
					Value:      imp,
					ThreatName: fmt.Sprintf("Malicious Behavior Signal: %s", risk),
					Verdict:    VerdictMalicious,
				})
			}
		}
	}

	return detections, nil
}

// calculateEntropyFromSection calculates Shannon entropy of a PE section.
func calculateEntropyFromSection(sec *pe.Section) (float64, error) {
	data, err := sec.Data()
	if err != nil {
		return 0, err
	}

	if len(data) == 0 {
		return 0, nil
	}

	counts := make([]int, 256)
	for _, b := range data {
		counts[b]++
	}

	var entropy float64
	for _, count := range counts {
		if count == 0 {
			continue
		}
		p := float64(count) / float64(len(data))
		entropy -= p * math.Log2(p)
	}

	return entropy, nil
}
