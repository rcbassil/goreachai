package main

import (
	"fmt"
	"os"

	"github.com/rcbassil/goreachai/pkg/osv"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Println("Usage: go run main.go <path-to-osv-json-or-dir>")
		os.Exit(1)
	}

	target := os.Args[1]

	// Test single file parsing
	vuln, err := osv.ParseOSVFile(target)
	if err == nil {
		fmt.Printf("Successfully parsed OSV ID: %s\n", vuln.ID)
		fmt.Printf("Summary: %s\n", vuln.Summary)
		for _, aff := range vuln.Affected {
			fmt.Printf("Affected Package: %s (%s)\n", aff.Package.Name, aff.Package.Ecosystem)
		}
		return
	}

	// Fallback to directory parsing if it's a folder
	vulns, err := osv.ParseOSVDirectory(target)
	if err != nil {
		fmt.Printf("Error parsing target: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Successfully bulk-parsed %d vulnerabilities from directory.\n", len(vulns))
}
