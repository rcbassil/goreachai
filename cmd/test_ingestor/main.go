package main

import (
	"fmt"
	"os"

	"github.com/rcbassil/goreachai/pkg/vulndb"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Println("Usage: go run main.go <path-to-osv-json-directory>")
		os.Exit(1)
	}

	vulnDir := os.Args[1]

	// 1. Instantiate the Ingestor index
	index := vulndb.NewVulnerabilityIndex()

	// 2. Run the Ingestion workflow
	if err := index.IngestDirectory(vulnDir); err != nil {
		fmt.Printf("Error during ingestion: %v\n", err)
		os.Exit(1)
	}

	// 3. Example Lookup (e.g., checking if github.com/gin-gonic/gin has vulnerabilities)
	targetEco := "Go"
	targetPkg := "github.com/gin-gonic/gin"

	vulns := index.LookupPackage(targetEco, targetPkg)
	fmt.Printf("\nQuerying index for %s (%s):\n", targetPkg, targetEco)
	if len(vulns) == 0 {
		fmt.Println("No vulnerabilities found in index for this package.")
	} else {
		for _, v := range vulns {
			fmt.Printf("  - Vulnerability ID: %s\n    Summary: %s\n", v.ID, v.Summary)
		}
	}
}
