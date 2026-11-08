package sarif

import (
	"encoding/json"
	"os"

	"reachability-test-repo/pkg/analyzer"
	"reachability-test-repo/pkg/llm"
)

type SARIFReport struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []SARIFRun `json:"runs"`
}

type SARIFRun struct {
	Tool    SARIFTool     `json:"tool"`
	Results []SARIFResult `json:"results"`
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
	RuleID     string          `json:"ruleId"`
	Level      string          `json:"level"` // "error", "warning", "note"
	Message    SARIFMessage    `json:"message"`
	Locations  []SARIFLocation `json:"locations"`
	Properties map[string]any  `json:"properties,omitempty"`
}

type SARIFMessage struct {
	Text string `json:"text"`
}

type SARIFLocation struct {
	PhysicalLocation SARIFPhysicalLocation `json:"physicalLocation"`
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
}

func GenerateSARIFReport(findings []AugmentedFinding, outputPath string) error {
	report := SARIFReport{
		Schema:  "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0-rtm.5.json",
		Version: "2.1.0",
		Runs: []SARIFRun{
			{
				Tool: SARIFTool{
					Driver: SARIFDriver{
						Name:           "Govulnpath AI",
						Version:        "1.0.0",
						InformationUri: "https://github.com/rcbassil/govulnpath",
					},
				},
				Results: convertResults(findings),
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
	var results []SARIFResult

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

		// Skip reporting if it wasn't even statically reachable
		if !f.StaticReachable {
			continue
		}

		msg := f.Summary
		if f.LLMAssessment != nil {
			msg = f.Summary + " | LLM Reasoning: " + f.LLMAssessment.Reasoning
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
				},
			},
			Properties: map[string]any{
				"package_name":      f.PackageName,
				"installed_version": f.InstalledVersion,
				"is_true_positive":  isTP,
				"confidence_score":  getConfidence(f.LLMAssessment),
			},
		}

		results = append(results, result)
	}

	return results
}

func getConfidence(assessment *llm.Assessment) float64 {
	if assessment == nil {
		return 0.0
	}
	return assessment.ConfidenceScore
}
