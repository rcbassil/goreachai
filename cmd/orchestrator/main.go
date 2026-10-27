package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"reachability-test-repo/pkg/analyzer"
	"reachability-test-repo/pkg/llm"
	"reachability-test-repo/pkg/vulndb"
)

// AugmentedFinding combines orchestrator finding with the LLM assessment
type AugmentedFinding struct {
	analyzer.UnifiedFinding
	LLMAssessment *llm.Assessment `json:"llm_assessment,omitempty"`
}

// parseCSVSet splits a comma-separated flag value into a lookup set, trimming
// whitespace and dropping empty entries. An empty input yields an empty set.
func parseCSVSet(csv string) map[string]bool {
	if csv == "" {
		return nil
	}
	set := make(map[string]bool)
	for _, part := range strings.Split(csv, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			set[part] = true
		}
	}
	return set
}

// filterFindings keeps only findings matching --filter-functions and/or --filter-osv,
func filterFindings(findings []analyzer.UnifiedFinding, functionsCSV, osvCSV string) []analyzer.UnifiedFinding {
	functionSet := parseCSVSet(functionsCSV)
	osvSet := parseCSVSet(osvCSV)

	var filtered []analyzer.UnifiedFinding
	for _, f := range findings {
		if functionSet != nil && !functionSet[f.CandidateFunction.FunctionName] {
			continue
		}
		if osvSet != nil && !osvSet[f.VulnerabilityID] {
			continue
		}
		filtered = append(filtered, f)
	}
	return filtered
}

func main() {
	repoFlag := flag.String("repo", "", "Path to target repository root")
	vulnFlag := flag.String("vulns", "", "Path to directory containing OSV JSON records")
	extractorFlag := flag.String("extractor", "cmd/extractor/extract_paths.go", "Path to extract_paths.go script")
	moduleFlag := flag.String("module", "", "Target module name to trace (e.g., github.com/gin-gonic/gin)")
	filterFunctionsFlag := flag.String("filter-functions", "", "Comma-separated candidate_function.function_name values to keep before LLM triage; empty means no filtering by name")
	filterOSVFlag := flag.String("filter-osv", "", "Comma-separated vulnerability_id (OSV) values to keep before LLM triage; empty means no filtering by advisory")
	promptModeFlag := flag.String("prompt-mode", "few-shot", "Prompt strategy to use: zero-shot or few-shot")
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

	// Filter down to specific candidates/advisories before any LLM call is made, so a
	// broad --module (which can match thousands of unrelated library-internal candidates)
	if *filterFunctionsFlag != "" || *filterOSVFlag != "" {
		before := len(findings)
		findings = filterFindings(findings, *filterFunctionsFlag, *filterOSVFlag)
		fmt.Fprintf(os.Stderr, "Filtered findings from %d to %d using --filter-functions/--filter-osv.\n", before, len(findings))
	}

	// 3. Serialize and print the final unified findings payload
	output, err := json.MarshalIndent(findings, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to format JSON findings: %v\n", err)
		os.Exit(1)
	}

	fmt.Fprintln(os.Stderr, "\n=== Unified Analysis Findings (Ready for LLM Triage) ===")
	fmt.Println(string(output))

	providerName := "openai" // or "gemini", "ollama"
	llmClient, err := llm.GetProvider(providerName, "")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to initialize LLM provider: %v\n", err)
		os.Exit(1)
	}

	var augmentedReports []AugmentedFinding

	fmt.Fprintln(os.Stderr, "\nStarting LLM Triage Loop...")

	for _, finding := range findings {
		augmented := AugmentedFinding{UnifiedFinding: finding}

		if !finding.NeedsLLMTriage {
			fmt.Fprintf(os.Stderr, "Skipping LLM triage for %s \n", finding.VulnerabilityID)
			augmentedReports = append(augmentedReports, augmented)
			continue
		}

		fmt.Fprintf(os.Stderr, "Evaluating %s in %s...\n", finding.VulnerabilityID, finding.PackageName)

		userPrompt := fmt.Sprintf(`
Vulnerability ID: %s
Package: %s (Version: %s)
Summary: %s

Function: %s
File: %s:%d
Source Code Snippet:
%s
`, finding.VulnerabilityID, finding.PackageName, finding.InstalledVersion, finding.Summary,
			finding.CandidateFunction.FunctionName, finding.CandidateFunction.FilePath,
			finding.CandidateFunction.LineNumber, finding.CandidateFunction.SourceCode)

		// Map flag to type
		mode := llm.ModeFewShot
		if *promptModeFlag == "zero-shot" {
			mode = llm.ModeZeroShot
		}

		// Fetch the appropriate system prompt
		systemPrompt := llm.GetSystemPrompt(mode)
		// Pass systemPrompt to the LLM client inside the triage loop...
		assessment, err := llmClient.Analyze(systemPrompt, userPrompt)
		if err != nil {
			fmt.Fprintf(os.Stderr, "LLM Triage failed for %s: %v\n", finding.VulnerabilityID, err)
			augmented.LLMAssessment = &llm.Assessment{
				IsTruePositive:    false,
				Reasoning:         fmt.Sprintf("Error during LLM invocation: %v", err),
				ConfidenceScore:   0.0,
				AmbiguityResolved: false,
			}
		} else {
			augmented.LLMAssessment = assessment
			if assessment.IsTruePositive {
				fmt.Fprintf(os.Stderr, "Verdict: TRUE POSITIVE (Confidence: %.2f)\n", assessment.ConfidenceScore)
			} else {
				fmt.Fprintf(os.Stderr, "Verdict: FALSE POSITIVE ELIMINATED (Confidence: %.2f)\n", assessment.ConfidenceScore)
			}
		}

		augmentedReports = append(augmentedReports, augmented)
	}

	outputFile := "outputs/hybrid_evaluation_report.json"
	fileData, err := json.MarshalIndent(augmentedReports, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to marshal evaluation report: %v\n", err)
		os.Exit(1)
	}

	err = os.WriteFile(outputFile, fileData, 0644)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to write report to file %s: %v\n", outputFile, err)
		os.Exit(1)
	}

	fmt.Fprintf(os.Stderr, "\nTriage complete! Final assessment successfully saved to %s\n", outputFile)

}
