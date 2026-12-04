package main

import (
	"fmt"
	"io"
	"sync"

	"github.com/rcbassil/goreachai/pkg/analyzer"
	"github.com/rcbassil/goreachai/pkg/llm"
	"github.com/rcbassil/goreachai/pkg/sarif"
)

// defaultConcurrency is how many LLM calls run at once against a hosted API. A local Ollama
// server usually answers one request at a time, so queueing more only makes them time out.
const defaultConcurrency = 4

func resolveConcurrency(requested int, provider string) int {
	switch {
	case requested > 0:
		return requested
	case provider == "ollama":
		return 1
	default:
		return defaultConcurrency
	}
}

// triageFindings sends every finding that needs it to the LLM, at most concurrency at a
// time. The returned reports are in the order of findings, whatever order the calls finish
// in; progress lines are written to log as they do. failed counts the calls that returned
// no verdict.
func triageFindings(client llm.Provider, mode llm.PromptMode, findings []analyzer.UnifiedFinding, concurrency int, log io.Writer) (reports []sarif.AugmentedFinding, failed int) {
	reports = make([]sarif.AugmentedFinding, len(findings))
	total := 0
	for i, f := range findings {
		reports[i] = sarif.AugmentedFinding{UnifiedFinding: f, PromptMode: mode}
		if f.NeedsLLMTriage {
			total++
		}
	}

	var wg sync.WaitGroup
	var mu sync.Mutex // guards done, failed and log
	done := 0
	slots := make(chan struct{}, max(concurrency, 1))
	for i := range reports {
		report := &reports[i] // each goroutine writes only its own element
		if !report.NeedsLLMTriage {
			continue
		}
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			result, err := client.Analyze(mode, buildUserPrompt(report.UnifiedFinding))

			mu.Lock()
			defer mu.Unlock()
			done++
			where := fmt.Sprintf("[%d/%d] %s %s", done, total, report.VulnerabilityID, report.CandidateFunction.FunctionName)
			if err != nil {
				failed++
				report.TriageError = err.Error()
				fmt.Fprintf(log, "   %s: [TRIAGE FAILED] %v\n", where, err)
				return
			}
			report.LLMAssessment = result.Assessment
			report.LLMProvider = result.ProviderName
			report.LLMModel = result.Model
			verdict := "FALSE POSITIVE ELIMINATED"
			if result.Assessment.IsTruePositive {
				verdict = "TRUE POSITIVE"
			}
			fmt.Fprintf(log, "   %s: [%s] (Confidence: %.2f)\n", where, verdict, result.Assessment.ConfidenceScore)
		})
	}
	wg.Wait()
	return reports, failed
}
