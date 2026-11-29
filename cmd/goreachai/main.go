package main

import (
	"fmt"
	"os"

	"github.com/rcbassil/goreachai/pkg/analyzer"
	"github.com/rcbassil/goreachai/pkg/llm"
	"github.com/rcbassil/goreachai/pkg/sarif"
	"github.com/rcbassil/goreachai/pkg/vulndb"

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
	var maxLLMCalls int
	var dryRun bool

	var rootCmd = &cobra.Command{
		Use:   "goreachai",
		Short: "Hybrid Go Vulnerability AI Engine (Static Analysis + Multi-Provider LLM)",
		Run: func(cmd *cobra.Command, args []string) {
			if repo == "" || vulns == "" {
				fmt.Fprintln(os.Stderr, "Error: --repo and --vulns flags are required.")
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

			// Step 2: decide which modules are worth the expensive stages. With --module the
			// user has chosen; otherwise only dependencies whose installed version is inside
			// an advisory's affected range are scanned. This check is free (no extractor,
			// no LLM), so everything else is never extracted or sent to a model.
			var modules []string
			if module != "" {
				modules = []string{module}
				fmt.Printf("Step 2: Scanning only the module given with --module: %s\n\n", module)
			} else {
				fmt.Println("Step 2: Finding dependencies whose installed version is affected by an advisory...")
				affected, err := analyzer.FindAffectedModules(repo, index)
				if err != nil {
					fmt.Printf("Failed to determine affected modules: %v\n", err)
					os.Exit(1)
				}
				if len(affected) == 0 {
					fmt.Println("No dependency in go.mod has an advisory affecting its installed version. Nothing to scan.")
					if dryRun {
						return
					}
					if err := sarif.GenerateSARIFReport(nil, output); err != nil {
						fmt.Printf("Failed to generate SARIF report: %v\n", err)
						os.Exit(1)
					}
					fmt.Printf("Wrote an empty SARIF report -> %s\n", output)
					return
				}
				fmt.Printf("%d affected module(s); the rest of go.mod is skipped:\n", len(affected))
				for _, a := range affected {
					fmt.Printf("  - %s %s (%d advisor%s)\n", a.Module, a.Version, len(a.Advisories), plural(len(a.Advisories)))
					modules = append(modules, a.Module)
				}
				fmt.Println()
			}

			fmt.Println("Step 3: Running Integrated Orchestrator (Version + SSA Reachability) per module...")
			var findings []analyzer.UnifiedFinding
			var failedModules []string
			for i, m := range modules {
				fmt.Printf("  [%d/%d] %s\n", i+1, len(modules), m)
				moduleFindings, err := analyzer.RunIntegratedOrchestrator(repo, extractor, m, index)
				if err != nil {
					fmt.Printf("    FAILED: %v\n", err)
					failedModules = append(failedModules, m)
					continue
				}
				fmt.Printf("    %d finding(s)\n", len(moduleFindings))
				findings = append(findings, moduleFindings...)
			}
			if len(failedModules) == len(modules) {
				fmt.Println("Every module failed; no report written.")
				os.Exit(1)
			}

			if filterFunctions != "" || filterOSV != "" {
				before := len(findings)
				findings = analyzer.FilterFindings(findings, filterFunctions, filterOSV)
				fmt.Printf("Filtered findings from %d to %d using --filter-functions/--filter-osv.\n\n", before, len(findings))
			}

			toTriage := 0
			for _, f := range findings {
				if f.NeedsLLMTriage {
					toTriage++
				}
			}
			proven := 0
			for _, f := range findings {
				if f.CandidateFunction.ProvenUnreachable {
					proven++
				}
			}
			fmt.Printf("%d finding(s) in total, %d need LLM triage, %d cleared by constant propagation without the LLM.\n", len(findings), toTriage, proven)
			if dryRun {
				fmt.Println("--dry-run: stopping before any LLM call; no report written.")
				return
			}
			if maxLLMCalls > 0 && toTriage > maxLLMCalls {
				fmt.Printf("Refusing to run: %d LLM calls needed, --max-llm-calls is %d. "+
					"Narrow the scan with --module, --filter-functions or --filter-osv, or raise the limit.\n", toTriage, maxLLMCalls)
				os.Exit(1)
			}
			fmt.Println()

			fmt.Printf("Step 4: Initializing LLM Provider (%s / Mode: %s)...\n", provider, promptMode)
			llmClient, err := llm.GetProvider(provider, model)
			if err != nil {
				fmt.Printf("Failed to initialize LLM provider: %v\n", err)
				os.Exit(1)
			}

			var augmentedReports []sarif.AugmentedFinding

			parsedPromptMode := llm.PromptMode(promptMode)

			fmt.Println("\nExecuting Semantic Triage Loop...")
			for _, finding := range findings {
				augmented := sarif.AugmentedFinding{UnifiedFinding: finding, PromptMode: parsedPromptMode}

				if !finding.NeedsLLMTriage {
					augmentedReports = append(augmentedReports, augmented)
					continue
				}

				userPrompt := buildUserPrompt(finding)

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
					augmented.LLMProvider = analysisResult.ProviderName
					augmented.LLMModel = analysisResult.Model
					if analysisResult.Assessment.IsTruePositive {
						fmt.Printf("   [TRUE POSITIVE] %s (Confidence: %.2f)\n", finding.VulnerabilityID, analysisResult.Assessment.ConfidenceScore)
					} else {
						fmt.Printf("   [FALSE POSITIVE ELIMINATED] %s (Confidence: %.2f)\n", finding.VulnerabilityID, analysisResult.Assessment.ConfidenceScore)
					}
				}

				augmentedReports = append(augmentedReports, augmented)
			}

			fmt.Printf("\nStep 5: Generating SARIF Report -> %s\n", output)
			if err := sarif.GenerateSARIFReport(augmentedReports, output); err != nil {
				fmt.Printf("Failed to generate SARIF report: %v\n", err)
				os.Exit(1)
			}

			if len(failedModules) > 0 {
				fmt.Printf("Scan finished, but %d module(s) failed and are missing from the report: %v\n", len(failedModules), failedModules)
				os.Exit(1)
			}
			fmt.Println("Scan completed successfully!")
		},
	}

	// Bind flags
	rootCmd.Flags().StringVar(&repo, "repo", "", "Path to target repository root (required)")
	rootCmd.Flags().StringVar(&vulns, "vulns", "", "Path to directory containing OSV JSON records (required)")
	rootCmd.Flags().StringVar(&module, "module", "", "Scan only this Go module (default: every go.mod dependency with an advisory affecting its installed version)")
	rootCmd.Flags().StringVar(&extractor, "extractor", "pkg/static/extract_paths.go", "Path to extractor script")
	rootCmd.Flags().StringVar(&provider, "provider", "openai", "LLM provider: openai, gemini, ollama")
	rootCmd.Flags().StringVar(&model, "model", "", "Specific model name override")
	rootCmd.Flags().StringVar(&promptMode, "prompt-mode", "few-shot", "Prompt strategy: zero-shot or few-shot")
	rootCmd.Flags().StringVar(&filterFunctions, "filter-functions", "", "Comma-separated candidate function names to keep before LLM triage (empty = no filtering)")
	rootCmd.Flags().StringVar(&filterOSV, "filter-osv", "", "Comma-separated OSV IDs to keep before LLM triage (empty = no filtering)")
	rootCmd.Flags().IntVar(&maxLLMCalls, "max-llm-calls", 0, "Refuse to start if more than this many LLM calls would be needed (0 = no limit)")
	rootCmd.Flags().BoolVar(&dryRun, "dry-run", false, "Do everything except the LLM calls: report which modules and how many findings would be triaged, then stop")
	rootCmd.Flags().StringVar(&output, "output", "results.sarif", "Output path for SARIF v2.1.0 report")

	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func plural(n int) string {
	if n == 1 {
		return "y"
	}
	return "ies"
}

// buildUserPrompt is the per-finding message sent to the LLM: the advisory, the
// candidate function, and, when the extractor found one, the call path with the
// constant arguments each caller passes.
func buildUserPrompt(f analyzer.UnifiedFinding) string {
	c := f.CandidateFunction
	prompt := fmt.Sprintf(`
Vulnerability ID: %s
Package: %s (Version: %s)
Summary: %s

Function: %s
File: %s:%d
Source Code Snippet:
%s
`, f.VulnerabilityID, f.PackageName, f.InstalledVersion, f.Summary,
		c.FunctionName, c.FilePath, c.LineNumber, c.SourceCode)

	if ctx := c.CallContext(); ctx != "" {
		prompt += "\nCall path from the program entry point to this function (nearest callers last):\n" + ctx
	} else {
		prompt += "\nCall path: not available for this function.\n"
	}
	if facts := c.FactsContext(); facts != "" {
		prompt += "\nConstant facts (resolved by static analysis; exact, not a guess):\n" + facts
	}
	return prompt
}
