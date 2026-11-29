package sarif

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/rcbassil/goreachai/pkg/analyzer"
	"github.com/rcbassil/goreachai/pkg/llm"
)

func TestReportRecordsProviderAndModel(t *testing.T) {
	findings := []AugmentedFinding{
		{ // cleared by constant propagation: no LLM involved
			UnifiedFinding: analyzer.UnifiedFinding{
				VulnerabilityID: "GO-1", StaticReachable: true,
				CandidateFunction: analyzer.SSACandidate{ProvenUnreachable: true, UnreachableReason: "dead branch"},
			},
		},
		{
			UnifiedFinding: analyzer.UnifiedFinding{VulnerabilityID: "GO-2", StaticReachable: true},
			LLMAssessment:  &llm.Assessment{IsTruePositive: true, ConfidenceScore: 0.9},
			PromptMode:     llm.ModeFewShot,
			LLMProvider:    "ollama",
			LLMModel:       "llama3",
		},
	}
	out := filepath.Join(t.TempDir(), "r.sarif")
	if err := GenerateSARIFReport(findings, out); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(out)
	var rep SARIFReport
	if err := json.Unmarshal(data, &rep); err != nil {
		t.Fatal(err)
	}
	run := rep.Runs[0]
	if run.Properties != (RunProperties{LLMProvider: "ollama", LLMModel: "llama3", PromptMode: "few-shot"}) {
		t.Errorf("run properties = %+v", run.Properties)
	}
	if got := run.Results[1].Properties; got.LLMProvider != "ollama" || got.LLMModel != "llama3" {
		t.Errorf("result properties = %+v", got)
	}
	if got := run.Results[0].Properties; got.LLMModel != "" || got.StaticProof != "dead branch" {
		t.Errorf("statically cleared result should name no model: %+v", got)
	}
}
