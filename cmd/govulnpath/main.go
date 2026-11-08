package main

import (
	"fmt"
	"os"

	"reachability-test-repo/pkg/analyzer"
	"reachability-test-repo/pkg/llm"
	"reachability-test-repo/pkg/sarif"
	"reachability-test-repo/pkg/vulndb"

	"github.com/spf13/cobra"
)

func main() {
	var repo string
	var vulns string
	var module string
	var extractor string
	var provider string
	var model string
	var promptMode string
	var output string
	var filterFunctions string
	var filterOSV string

	var rootCmd = &cobra.Command{
		Use:   "govulnpath",
		Short: "Hybrid Go Vulnerability AI Engine (Static Analysis + Multi-Provider LLM)",
		Run: func(cmd *cobra.Command, args []string) {
			if repo == "" || vulns == "" || module == "" {
				fmt.Fprintln(os.Stderr, "Error: --repo, --vulns, and --module flags are required.")
				cmd.Help()
				os.Exit(1)
			}

			fmt.Println("Step 1: Loading OSV Vulnerability Database Index...")
			index := vulndb.NewVulnerabilityIndex()
			if err := index.IngestDirectory(vulns); err != nil {
				fmt.Printf("Failed to ingest OSV directory: %v\n", err)
				os.Exit(1)
			}
			fmt.Printf("Loaded %d vulnerabilities into index.\n\n", index.GetTotalLoaded())

			fmt.Println("Step 2: Running Integrated Orchestrator (Version + SSA Reachability)...")
			findings, err := analyzer.RunIntegratedOrchestrator(repo, extractor, module, index)
			if err != nil {
				fmt.Printf("Integrated orchestration failed: %v\n", err)
				os.Exit(1)
			}

			if filterFunctions != "" || filterOSV != "" {
				before := len(findings)
				findings = analyzer.FilterFindings(findings, filterFunctions, filterOSV)
				fmt.Printf("Filtered findings from %d to %d using --filter-functions/--filter-osv.\n\n", before, len(findings))
			}

			fmt.Printf("Step 3: Initializing LLM Provider (%s / Mode: %s)...\n", provider, promptMode)
			llmClient, err := llm.GetProvider(provider, model)
			if err != nil {
				fmt.Printf("Failed to initialize LLM provider: %v\n", err)
				os.Exit(1)
			}

			var augmentedReports []sarif.AugmentedFinding

			parsedPromptMode := llm.PromptMode(promptMode)

			fmt.Println("\nExecuting Semantic Triage Loop...")
			for _, finding := range findings {
				augmented := sarif.AugmentedFinding{UnifiedFinding: finding}

				if !finding.NeedsLLMTriage {
					augmentedReports = append(augmentedReports, augmented)
					continue
				}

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

				analysisResult, err := llmClient.Analyze(parsedPromptMode, userPrompt)
				if err != nil {
					fmt.Printf("LLM Triage failed for %s: %v\n", finding.VulnerabilityID, err)
					augmented.LLMAssessment = &llm.Assessment{
						IsTruePositive:    false,
						Reasoning:         fmt.Sprintf("Error during LLM invocation: %v", err),
						ConfidenceScore:   0.0,
						AmbiguityResolved: false,
					}
				} else {
					augmented.LLMAssessment = analysisResult.Assessment
					if analysisResult.Assessment.IsTruePositive {
						fmt.Printf("   [TRUE POSITIVE] %s (Confidence: %.2f)\n", finding.VulnerabilityID, analysisResult.Assessment.ConfidenceScore)
					} else {
						fmt.Printf("   [FALSE POSITIVE ELIMINATED] %s (Confidence: %.2f)\n", finding.VulnerabilityID, analysisResult.Assessment.ConfidenceScore)
					}
				}

				augmentedReports = append(augmentedReports, augmented)
			}

			fmt.Printf("\nStep 4: Generating SARIF Report -> %s\n", output)
			if err := sarif.GenerateSARIFReport(augmentedReports, output); err != nil {
				fmt.Printf("Failed to generate SARIF report: %v\n", err)
				os.Exit(1)
			}

			fmt.Println("Scan completed successfully!")
		},
	}

	// Bind flags
	rootCmd.Flags().StringVar(&repo, "repo", "", "Path to target repository root (required)")
	rootCmd.Flags().StringVar(&vulns, "vulns", "", "Path to directory containing OSV JSON records (required)")
	rootCmd.Flags().StringVar(&module, "module", "", "Target Go module name to trace (required)")
	rootCmd.Flags().StringVar(&extractor, "extractor", "pkg/static/extract_paths.go", "Path to extractor script")
	rootCmd.Flags().StringVar(&provider, "provider", "openai", "LLM provider: openai, gemini, ollama")
	rootCmd.Flags().StringVar(&model, "model", "", "Specific model name override")
	rootCmd.Flags().StringVar(&promptMode, "prompt-mode", "few-shot", "Prompt strategy: zero-shot or few-shot")
	rootCmd.Flags().StringVar(&filterFunctions, "filter-functions", "", "Comma-separated candidate function names to keep before LLM triage (empty = no filtering)")
	rootCmd.Flags().StringVar(&filterOSV, "filter-osv", "", "Comma-separated OSV IDs to keep before LLM triage (empty = no filtering)")
	rootCmd.Flags().StringVar(&output, "output", "results.sarif", "Output path for SARIF v2.1.0 report")

	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
