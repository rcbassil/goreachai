package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"reachability-test-repo/pkg/analyzer"
	"reachability-test-repo/pkg/vulndb"
)

func main() {
	repoFlag := flag.String("repo", "", "Path to target repository root")
	vulnFlag := flag.String("vulns", "", "Path to directory containing OSV JSON records")
	extractorFlag := flag.String("extractor", "cmd/extractor/extract_paths.go", "Path to extract_paths.go script")
	moduleFlag := flag.String("module", "", "Target module name to trace (e.g., github.com/gin-gonic/gin)")
	flag.Parse()

	if *repoFlag == "" || *vulnFlag == "" || *moduleFlag == "" {
		fmt.Fprintln(os.Stderr, "Error: --repo, --vulns, and --module flags are required.")
		fmt.Fprintln(os.Stderr, "Usage: go run cmd/orchestrator/main.go --repo <path> --vulns <path> --module <name> [--extractor <path>]")
		os.Exit(1)
	}

	// All progress/status output goes to stderr, so stdout is just the final JSON
	// array and a plain `> findings.json` redirect works.
	fmt.Fprintln(os.Stderr, "Step 1: Loading OSV Vulnerability Database Index...")
	index := vulndb.NewVulnerabilityIndex()
	if err := index.IngestDirectory(*vulnFlag); err != nil {
		fmt.Fprintf(os.Stderr, "Failed to ingest OSV directory: %v\n", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "Loaded %d vulnerabilities into index.\n\n", index.GetTotalLoaded())

	fmt.Fprintln(os.Stderr, "Step 2: Running Integrated Orchestrator (Version + SSA Reachability)...")
	findings, err := analyzer.RunIntegratedOrchestrator(*repoFlag, *extractorFlag, *moduleFlag, index)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Integrated orchestration failed: %v\n", err)
		os.Exit(1)
	}

	// 3. Serialize and print the final unified findings payload
	output, err := json.MarshalIndent(findings, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to format JSON findings: %v\n", err)
		os.Exit(1)
	}

	fmt.Fprintln(os.Stderr, "\n=== Unified Analysis Findings (Ready for LLM Triage) ===")
	fmt.Println(string(output))
}
