package scanner

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// YaraRule represents a simplified YARA rule for the Shield Engine.
type YaraRule struct {
	Name        string
	Description string
	Patterns    []string // literal strings for now
	Condition   string
	SourceFile  string
}

// YaraDetector implements the Detector interface using YARA rules.
type YaraDetector struct {
	rules []YaraRule
}

// NewYaraDetector loads rules from a directory.
func NewYaraDetector(rulesDir string) (*YaraDetector, error) {
	d := &YaraDetector{}
	fmt.Printf("[*] Loading YARA-Lite engine from %s...\n", rulesDir)
	err := filepath.Walk(rulesDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() && strings.HasSuffix(info.Name(), ".yar") {
			rules, err := parseYaraFile(path)
			if err != nil {
				return nil
			}
			d.rules = append(d.rules, rules...)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	fmt.Printf("[+] Loaded %d YARA rules into the engine\n", len(d.rules))
	return d, nil
}

func (d *YaraDetector) Name() string {
	return "Shield YARA-Lite Engine"
}

func (d *YaraDetector) Scan(ctx *ScanContext) ([]Detection, error) {
	dataStr := string(ctx.Data)

	var detections []Detection
	for _, rule := range d.rules {
		matches := make(map[string]bool)
		for _, pattern := range rule.Patterns {
			if strings.Contains(dataStr, pattern) {
				matches[pattern] = true
			}
		}

		// Simplified condition logic
		detected := false
		if strings.Contains(rule.Condition, "all of them") {
			if len(matches) == len(rule.Patterns) {
				detected = true
			}
		} else if strings.Contains(rule.Condition, "any of them") || rule.Condition == "" {
			if len(matches) > 0 {
				detected = true
			}
		} else if strings.Contains(rule.Condition, " and ") {
			// Very basic AND logic for two patterns
			parts := strings.Split(rule.Condition, " and ")
			if len(parts) == 2 {
				// For now, if any patterns match and it says 'and', we check if we have at least 2 matches.
				if len(matches) >= 2 {
					detected = true
				}
			}
		} else {
			// Default to 'any' if condition is unknown
			if len(matches) > 0 {
				detected = true
			}
		}

		if detected {
			detections = append(detections, Detection{
				Engine:     "YARA",
				Type:       "Rule",
				Value:      rule.Name,
				ThreatName: rule.Description,
				Verdict:    VerdictMalicious,
			})
		}
	}

	return detections, nil
}

// parseYaraFile is a very basic parser for YARA-Lite.
func parseYaraFile(path string) ([]YaraRule, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var rules []YaraRule
	ruleRegex := regexp.MustCompile(`rule\s+(\w+)\s*\{([\s\S]*?)\}`)
	stringRegex := regexp.MustCompile(`\$[a-zA-Z0-9_]*\s*=\s*"([^"]+)"`)
	descRegex := regexp.MustCompile(`description\s*=\s*"([^"]+)"`)
	condRegex := regexp.MustCompile(`condition:\s*([\s\S]*?)(\}|$)`)

	matches := ruleRegex.FindAllStringSubmatch(string(content), -1)
	for _, m := range matches {
		name := m[1]
		body := m[2]

		rule := YaraRule{
			Name:       name,
			SourceFile: path,
		}

		// Extract description
		descMatch := descRegex.FindStringSubmatch(body)
		if len(descMatch) > 1 {
			rule.Description = descMatch[1]
		} else {
			rule.Description = "Detected via Shield YARA Rule: " + name
		}

		// Extract strings (patterns)
		strMatches := stringRegex.FindAllStringSubmatch(body, -1)
		for _, sm := range strMatches {
			rule.Patterns = append(rule.Patterns, sm[1])
		}

		// Extract condition
		condMatch := condRegex.FindStringSubmatch(body)
		if len(condMatch) > 1 {
			rule.Condition = strings.TrimSpace(condMatch[1])
		}

		if len(rule.Patterns) > 0 {
			rules = append(rules, rule)
		}
	}

	return rules, nil
}
