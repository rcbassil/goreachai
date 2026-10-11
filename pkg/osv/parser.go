package osv

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// ParseOSVFile reads and parses a single OSV JSON file.
func ParseOSVFile(filePath string) (*OSVulnerability, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("failed to read file %s: %w", filePath, err)
	}

	var vuln OSVulnerability
	if err := json.Unmarshal(data, &vuln); err != nil {
		return nil, fmt.Errorf("failed to parse JSON from %s: %w", filePath, err)
	}

	return &vuln, nil
}

// ParseOSVDirectory scans a directory (e.g., cloned golang/vulndb repository)
// and parses all JSON vulnerability records.
func ParseOSVDirectory(dirPath string) ([]OSVulnerability, error) {
	var vulns []OSVulnerability

	err := filepath.WalkDir(dirPath, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}

		// Look for .json files (skip directories and non-json files)
		if !d.IsDir() && filepath.Ext(path) == ".json" {
			vuln, parseErr := ParseOSVFile(path)
			if parseErr != nil {
				// Log or handle malformed files gracefully during bulk ingestion
				fmt.Fprintf(os.Stderr, "Warning: skipping file %s due to error: %v\n", path, parseErr)
				return nil
			}
			vulns = append(vulns, *vuln)
		}
		return nil
	})

	if err != nil {
		return nil, fmt.Errorf("failed to walk directory %s: %w", dirPath, err)
	}

	return vulns, nil
}
