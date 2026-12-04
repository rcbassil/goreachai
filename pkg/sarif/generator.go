package sarif

import (
	"encoding/json"
	"os"

	"github.com/rcbassil/goreachai/pkg/analyzer"
	"github.com/rcbassil/goreachai/pkg/llm"
)

type SARIFReport struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []SARIFRun `json:"runs"`
}

type SARIFRun struct {
	Tool       SARIFTool     `json:"tool"`
	Results    []SARIFResult `json:"results"`
	Properties RunProperties `json:"properties,omitempty"`
}

// RunProperties records how the triage was run, so reports from different runs can be
// compared. Empty when no finding went to an LLM.
type RunProperties struct {
	LLMProvider string `json:"llm_provider,omitempty"`
	LLMModel    string `json:"llm_model,omitempty"`
	PromptMode  string `json:"prompt_mode,omitempty"`
}

type SARIFTool struct {
	Driver SARIFDriver `json:"driver"`
}

type SARIFDriver struct {
	Name           string `json:"name"`
	Version        string `json:"version"`
	InformationUri string `json:"informationUri"`
}

type SARIFResult struct {
	RuleID     string           `json:"ruleId"`
	Level      string           `json:"level"` // "error", "warning", "note"
	Message    SARIFMessage     `json:"message"`
	Locations  []SARIFLocation  `json:"locations"`
	Properties ResultProperties `json:"properties,omitempty"`
}

type SARIFMessage struct {
	Text string `json:"text"`
}

type SARIFLocation struct {
	PhysicalLocation SARIFPhysicalLocation `json:"physicalLocation"`
	LogicalLocations []LogicalLocation     `json:"logicalLocations,omitempty"`
}

type LogicalLocation struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
}

type SARIFPhysicalLocation struct {
	ArtifactLocation SARIFArtifactLocation `json:"artifactLocation"`
	Region           SARIFRegion           `json:"region"`
}

type SARIFArtifactLocation struct {
	Uri string `json:"uri"`
}

type SARIFRegion struct {
	StartLine int `json:"startLine"`
}

// AugmentedFinding links the orchestrator result with the LLM assessment
type AugmentedFinding struct {
	analyzer.UnifiedFinding
	LLMAssessment *llm.Assessment `json:"llm_assessment,omitempty"`
	PromptMode    llm.PromptMode  `json:"prompt_mode,omitempty"`
	LLMProvider   string          `json:"llm_provider,omitempty"`
	LLMModel      string          `json:"llm_model,omitempty"`

	// TriageError is set when the LLM call failed. Such a finding has no verdict: it is
	// reported as needing review, never as a false positive.
	TriageError string `json:"triage_error,omitempty"`
}

// ResultProperties represents custom properties attached to each SARIF result
type ResultProperties struct {
	PackageName      string  `json:"package_name"`
	InstalledVersion string  `json:"installed_version"`
	FunctionName     string  `json:"function_name,omitempty"`
	IsTruePositive   bool    `json:"is_true_positive"`
	ConfidenceScore  float64 `json:"confidence_score"`
	LLMReasoning     string  `json:"llm_reasoning,omitempty"`
	StaticProof      string  `json:"static_proof,omitempty"` // set when constant propagation cleared the finding without the LLM
	PromptMode       string  `json:"prompt_mode,omitempty"`
	LLMProvider      string  `json:"llm_provider,omitempty"`
	LLMModel         string  `json:"llm_model,omitempty"`
	TriageError      string  `json:"triage_error,omitempty"` // the LLM call failed; is_true_positive stays true until reviewed
}

func GenerateSARIFReport(findings []AugmentedFinding, outputPath string) error {
	report := SARIFReport{
		Schema:  "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0-rtm.5.json",
		Version: "2.1.0",
		Runs: []SARIFRun{
			{
				Tool: SARIFTool{
					Driver: SARIFDriver{
						Name:           "Goreachai AI",
						Version:        "1.0.0",
						InformationUri: "https://github.com/rcbassil/goreachai",
					},
				},
				Results:    convertResults(findings),
				Properties: runProperties(findings),
			},
		},
	}

	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}

	return os.WriteFile(outputPath, data, 0644)
}

func convertResults(findings []AugmentedFinding) []SARIFResult {
	// non-nil so an empty scan serialises as "results": [] rather than null
	results := []SARIFResult{}

	for _, f := range findings {
		// Only report True Positives in the main SARIF findings list
		// (or include False Positives with "note" level for audit trails)
		isTP := true
		level := "error"
		if f.LLMAssessment != nil {
			isTP = f.LLMAssessment.IsTruePositive
			if !isTP {
				level = "note" // False positives recorded as audit notes
			}
		}
		if f.CandidateFunction.ProvenUnreachable {
			isTP = false
			level = "note"
		}

		if f.TriageError != "" {
			isTP = true
			level = "warning" // no verdict: needs review
		}

		// Skip reporting if it wasn't even statically reachable
		if !f.StaticReachable {
			continue
		}

		msg := f.Summary
		if f.LLMAssessment != nil {
			msg = f.Summary + " | LLM Reasoning: " + f.LLMAssessment.Reasoning
		}
		if f.CandidateFunction.ProvenUnreachable {
			msg = f.Summary + " | Static proof of unreachability: " + f.CandidateFunction.UnreachableReason
		}

		if f.TriageError != "" {
			msg = f.Summary + " | Needs review, LLM triage failed: " + f.TriageError
		}

		result := SARIFResult{
			RuleID: f.VulnerabilityID,
			Level:  level,
			Message: SARIFMessage{
				Text: msg,
			},
			Locations: []SARIFLocation{
				{
					PhysicalLocation: SARIFPhysicalLocation{
						ArtifactLocation: SARIFArtifactLocation{
							Uri: f.CandidateFunction.FilePath,
						},
						Region: SARIFRegion{
							StartLine: f.CandidateFunction.LineNumber,
						},
					},
					LogicalLocations: []LogicalLocation{
						{
							Name: f.CandidateFunction.FunctionName,
							Kind: "function",
						},
					},
				},
			},
			Properties: ResultProperties{
				PackageName:      f.PackageName,
				InstalledVersion: f.InstalledVersion,
				FunctionName:     f.CandidateFunction.FunctionName,
				IsTruePositive:   isTP,
				ConfidenceScore:  getConfidence(f.LLMAssessment),
				LLMReasoning:     getReasoning(f.LLMAssessment),
				PromptMode:       string(f.PromptMode),
				LLMProvider:      f.LLMProvider,
				LLMModel:         f.LLMModel,
				StaticProof:      f.CandidateFunction.UnreachableReason,
				TriageError:      f.TriageError,
			},
		}

		results = append(results, result)
	}

	return results
}

// runProperties takes the provider and model from the first finding an LLM judged. A
// report is written by one run, which uses one provider and model.
func runProperties(findings []AugmentedFinding) RunProperties {
	for _, f := range findings {
		if f.LLMModel != "" {
			return RunProperties{LLMProvider: f.LLMProvider, LLMModel: f.LLMModel, PromptMode: string(f.PromptMode)}
		}
	}
	return RunProperties{}
}

func getConfidence(assessment *llm.Assessment) float64 {
	if assessment == nil {
		return 0.0
	}
	return assessment.ConfidenceScore
}

func getReasoning(assessment *llm.Assessment) string {
	if assessment == nil {
		return ""
	}
	return assessment.Reasoning
}
