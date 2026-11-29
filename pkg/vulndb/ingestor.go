package vulndb

import (
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/rcbassil/goreachai/pkg/osv"
)

// VulnerabilityIndex provides fast in-memory lookups for package vulnerabilities.
type VulnerabilityIndex struct {
	mu sync.RWMutex
	// Maps ecosystem + ":" + packageName -> List of vulnerabilities
	byPackage   map[string][]osv.OSVulnerability
	totalLoaded int
}

// NewVulnerabilityIndex initializes an empty index.
func NewVulnerabilityIndex() *VulnerabilityIndex {
	return &VulnerabilityIndex{
		byPackage: make(map[string][]osv.OSVulnerability),
	}
}

// IngestDirectory runs the workflow: parses all OSV files in a given directory
// and indexes them for fast lookup by package name and ecosystem.
func (idx *VulnerabilityIndex) IngestDirectory(dirPath string) error {
	fmt.Fprintf(os.Stderr, "Ingestor: Loading OSV records from directory: %s\n", dirPath)

	vulns, err := osv.ParseOSVDirectory(dirPath)
	if err != nil {
		return fmt.Errorf("ingestion workflow failed during parsing: %w", err)
	}

	idx.mu.Lock()
	defer idx.mu.Unlock()

	for _, v := range vulns {
		for _, affected := range v.Affected {
			ecosystem := strings.ToLower(affected.Package.Ecosystem)
			pkgName := strings.ToLower(affected.Package.Name)

			if pkgName == "" {
				continue
			}

			key := fmt.Sprintf("%s:%s", ecosystem, pkgName)
			idx.byPackage[key] = append(idx.byPackage[key], v)
		}
	}

	idx.totalLoaded = len(vulns)
	fmt.Fprintf(os.Stderr, "Ingestor: Successfully indexed %d vulnerabilities across packages.\n", idx.totalLoaded)
	return nil
}

// LookupPackage checks if a specific ecosystem and package name have any known vulnerabilities.
func (idx *VulnerabilityIndex) LookupPackage(ecosystem, packageName string) []osv.OSVulnerability {
	idx.mu.RLock()
	defer idx.mu.RUnlock()

	key := fmt.Sprintf("%s:%s", strings.ToLower(ecosystem), strings.ToLower(packageName))
	return idx.byPackage[key]
}

// GetTotalLoaded returns the count of indexed items.
func (idx *VulnerabilityIndex) GetTotalLoaded() int {
	idx.mu.RLock()
	defer idx.mu.RUnlock()
	return idx.totalLoaded
}
