package main

import (
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rcbassil/goreachai/pkg/analyzer"
	"github.com/rcbassil/goreachai/pkg/llm"
)

type fakeProvider struct{ running, peak, calls atomic.Int32 }

func (p *fakeProvider) Analyze(mode llm.PromptMode, prompt string) (*llm.AnalysisResult, error) {
	p.calls.Add(1)
	n := p.running.Add(1)
	defer p.running.Add(-1)
	for {
		old := p.peak.Load()
		if n <= old || p.peak.CompareAndSwap(old, n) {
			break
		}
	}
	time.Sleep(20 * time.Millisecond)
	if strings.Contains(prompt, "GO-FAIL") {
		return nil, errors.New("boom")
	}
	return &llm.AnalysisResult{Assessment: &llm.Assessment{IsTruePositive: true}, Model: "m", ProviderName: "fake"}, nil
}

func TestTriageFindings(t *testing.T) {
	ids := []string{"GO-1", "GO-SKIP", "GO-FAIL", "GO-3", "GO-4", "GO-5", "GO-6"}
	var findings []analyzer.UnifiedFinding
	for _, id := range ids {
		findings = append(findings, analyzer.UnifiedFinding{VulnerabilityID: id, NeedsLLMTriage: id != "GO-SKIP"})
	}
	p := &fakeProvider{}
	reports, failed := triageFindings(p, llm.ModeFewShot, findings, 3, io.Discard)

	if failed != 1 || p.calls.Load() != 6 {
		t.Fatalf("failed = %d, calls = %d", failed, p.calls.Load())
	}
	if peak := p.peak.Load(); peak < 2 || peak > 3 {
		t.Errorf("peak concurrency = %d, want 2..3", peak)
	}
	for i, r := range reports {
		if r.VulnerabilityID != ids[i] {
			t.Fatalf("report %d is %s, want %s", i, r.VulnerabilityID, ids[i])
		}
		switch ids[i] {
		case "GO-SKIP":
			if r.LLMAssessment != nil || r.TriageError != "" {
				t.Errorf("skipped finding was triaged: %+v", r)
			}
		case "GO-FAIL":
			if r.LLMAssessment != nil || r.TriageError != "boom" {
				t.Errorf("failed finding must carry the error and no verdict: %+v", r)
			}
		default:
			if r.LLMAssessment == nil || r.LLMModel != "m" {
				t.Errorf("missing verdict for %s", ids[i])
			}
		}
	}
}

func TestResolveConcurrency(t *testing.T) {
	if resolveConcurrency(0, "openai") != defaultConcurrency || resolveConcurrency(0, "ollama") != 1 || resolveConcurrency(7, "ollama") != 7 {
		t.Error("unexpected concurrency defaults")
	}
}
