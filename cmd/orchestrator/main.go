package main

import (
	"encoding/json"
	"fmt"
	"os"

	"reachability-test-repo/pkg/analyzer"
	"reachability-test-repo/pkg/vulndb"
)

func main() {
	if len(os.Args) < 3 {
		fmt.Println("Usage: go run main.go <path-to-repo-root> <path-to-osv-json-directory>")
		os.Exit(1)
	}

	repoPath := os.Args[1]
	vulnDir := os.Args[2]

	// 1. Ingest Vulnerability Database Index
	index := vulndb.NewVulnerabilityIndex()
	if err := index.IngestDirectory(vulnDir); err != nil {
		fmt.Printf("Failed to ingest vulnerability directory: %v\n", err)
		os.Exit(1)
	}

	// 2. Run Orchestrator cross-referencing
	findings, err := analyzer.RunOrchestrator(repoPath, index)
	if err != nil {
		fmt.Printf("Orchestration failed: %v\n", err)
		os.Exit(1)
	}

	// 3. Print out or serialize JSON findings for Python / LLM ingestion
	output, _ := json.MarshalIndent(findings, "", "  ")
	fmt.Println("\n=== Orchestrator Analysis Findings ===")
	fmt.Println(string(output))
}
