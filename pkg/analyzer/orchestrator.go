package analyzer

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"reachability-test-repo/pkg/osv"
	"reachability-test-repo/pkg/vulndb"
)

// Dependency represents a parsed module and version from go.mod
type Dependency struct {
	Module  string
	Version string
}

// AnalysisFinding represents a unified finding linking SSA paths, go.mod versions, and OSV metadata
type AnalysisFinding struct {
	PackageName       string              `json:"package_name"`
	InstalledVersion  string              `json:"installed_version"`
	VulnerabilityID   string              `json:"vulnerability_id"`
	Summary           string              `json:"summary"`
	IsVulnerableRange bool                `json:"is_vulnerable_range"`
	OSVRecord         osv.OSVulnerability `json:"osv_record"`
}

// ParseGoMod reads a go.mod file and extracts required module dependencies and their versions.
func ParseGoMod(goModPath string) ([]Dependency, error) {
	file, err := os.Open(goModPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open go.mod at %s: %w", goModPath, err)
	}
	defer file.Close()

	var deps []Dependency
	scanner := bufio.NewScanner(file)
	inRequireBlock := false

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())

		// Skip comments and empty lines
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}

		// Handle block requires: require ( ... )
		if strings.HasPrefix(line, "require (") {
			inRequireBlock = true
			continue
		}
		if inRequireBlock && line == ")" {
			inRequireBlock = false
			continue
		}

		// Parse single-line require or lines inside a require block
		if strings.HasPrefix(line, "require ") || inRequireBlock {
			cleaned := strings.TrimPrefix(line, "require ")
			cleaned = strings.TrimSpace(cleaned)

			// Format is usually: module/path vX.Y.Z
			parts := strings.Fields(cleaned)
			if len(parts) >= 2 {
				module := parts[0]
				version := parts[1]
				deps = append(deps, Dependency{
					Module:  module,
					Version: version,
				})
			}
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("error reading go.mod: %w", err)
	}

	return deps, nil
}

// RunOrchestrator coordinates the dependency analysis and cross-references them with the OSV index
func RunOrchestrator(repoPath string, vulnIndex *vulndb.VulnerabilityIndex) ([]AnalysisFinding, error) {
	goModPath := filepath.Join(repoPath, "go.mod")
	if _, err := os.Stat(goModPath); os.IsNotExist(err) {
		return nil, fmt.Errorf("go.mod not found in repository path: %s", repoPath)
	}

	// 1. Parse go.mod dependencies
	deps, err := ParseGoMod(goModPath)
	if err != nil {
		return nil, err
	}

	var findings []AnalysisFinding

	// 2. Cross-reference dependencies with the OSV vulnerability index
	for _, dep := range deps {
		// Lookup vulnerabilities for this package under ecosystem "Go"
		vulns := vulnIndex.LookupPackage("Go", dep.Module)

		for _, v := range vulns {
			for _, affected := range v.Affected {
				if strings.EqualFold(affected.Package.Name, dep.Module) {
					// 3. Validate version range using SemVer logic
					isAffected := osv.IsVersionAffected(dep.Version, affected.Ranges)

					findings = append(findings, AnalysisFinding{
						PackageName:       dep.Module,
						InstalledVersion:  dep.Version,
						VulnerabilityID:   v.ID,
						Summary:           v.Summary,
						IsVulnerableRange: isAffected,
						OSVRecord:         v,
					})
				}
			}
		}
	}

	return findings, nil
}
