package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

func main() {
	sourceDir := `f:\Software Developement\Web Developement\Shield\prx-repo\prx-sd-signatures-main`
	rulesDest := `f:\Software Developement\Web Developement\Shield\rules`
	sigDBPath := `f:\Software Developement\Web Developement\Shield\signatures\open_shield_db.txt`

	fmt.Println("[*] Starting Bulk Integration...")

	// 1. Process YARA Rules
	yaraCount := 0
	err := filepath.Walk(filepath.Join(sourceDir, "yara"), func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() && strings.HasSuffix(info.Name(), ".yar") {
			relPath, _ := filepath.Rel(filepath.Join(sourceDir, "yara"), path)
			category := filepath.Dir(relPath)
			if category == "." {
				category = "general"
			}

			destDir := filepath.Join(rulesDest, category)
			os.MkdirAll(destDir, 0755)

			if err := processYara(path, filepath.Join(destDir, info.Name()), category); err == nil {
				yaraCount++
			}
		}
		return nil
	})
	if err != nil {
		fmt.Printf("[ERR] YARA processing failed: %v\n", err)
	}
	fmt.Printf("[+] Processed %d YARA rules\n", yaraCount)

	// 2. Process Hash Lists
	hashCount := 0
	err = filepath.Walk(filepath.Join(sourceDir, "hashes"), func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() && strings.HasSuffix(info.Name(), ".txt") {
			count, err := processHashes(path, sigDBPath)
			if err == nil {
				hashCount += count
			}
		}
		return nil
	})
	if err != nil {
		fmt.Printf("[ERR] Hash processing failed: %v\n", err)
	}
	fmt.Printf("[+] Integrated %d unique hashes\n", hashCount)

	fmt.Println("[*] Bulk Integration Complete.")
}

func processYara(src, dest, category string) error {
	content, err := os.ReadFile(src)
	if err != nil {
		return err
	}

	// Rebrand rules names to SHIELD_
	ruleRegex := regexp.MustCompile(`rule\s+([A-Za-z0-9_]+)`)
	branded := ruleRegex.ReplaceAllString(string(content), "rule SHIELD_$1")

	// Add Shield metadata
	metaInsert := fmt.Sprintf("    meta:\n        shield_engine = \"Shield\"\n        shield_category = %q\n", category)
	if strings.Contains(branded, "meta:") {
		branded = strings.Replace(branded, "meta:", metaInsert, 1)
	} else {
		// If no meta, insert after {
		branded = strings.Replace(branded, "{", "{\n"+metaInsert, 1)
	}

	return os.WriteFile(dest, []byte(branded), 0644)
}

func processHashes(src, destPath string) (int, error) {
	sFile, err := os.Open(src)
	if err != nil {
		return 0, err
	}
	defer sFile.Close()

	dFile, err := os.OpenFile(destPath, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0644)
	if err != nil {
		return 0, err
	}
	defer dFile.Close()

	// Determine hash type from filename or content
	base := filepath.Base(src)
	hashType := "SHA256" // Default
	if strings.Contains(base, "md5") {
		hashType = "MD5"
	} else if strings.Contains(base, "sha1") {
		hashType = "SHA1"
	}

	scanner := bufio.NewScanner(sFile)
	count := 0
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		parts := strings.Fields(line)
		if len(parts) >= 1 {
			hash := parts[0]
			name := "PRX.Imported"
			if len(parts) >= 2 {
				name = strings.Join(parts[1:], " ")
			}

			formatted := fmt.Sprintf("%s|%s|%s\n", hashType, strings.ToLower(hash), name)
			dFile.WriteString(formatted)
			count++
		}
	}
	return count, nil
}
