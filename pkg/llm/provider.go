package llm

import (
	_ "embed"
	"strings"
)

// Assessment represents the structured JSON response from the LLM
type Assessment struct {
	IsTruePositive    bool    `json:"is_true_positive"`
	ConfidenceScore   float64 `json:"confidence_score"`
	AmbiguityResolved bool    `json:"ambiguity_resolved"`
	Reasoning         string  `json:"reasoning"`
}

// AnalysisResult pairs the assessment with execution metadata for SARIF telemetry
type AnalysisResult struct {
	Assessment   *Assessment
	PromptMode   PromptMode
	Model        string
	ProviderName string
}

// Provider interface abstracts multi-LLM backend support. Analyze must be safe to call
// from several goroutines at once.
type Provider interface {
	Analyze(promptMode PromptMode, userPrompt string) (*AnalysisResult, error)
}

//go:embed prompts/zero_shot_system_prompt.txt
var zeroShotPrompt string

//go:embed prompts/few_shot_system_prompt.txt
var fewShotPrompt string

//go:embed prompts/examples/tp_example.txt
var tpExample string

//go:embed prompts/examples/fp_example.txt
var fpExample string

type PromptMode string

const (
	ModeZeroShot PromptMode = "zero-shot"
	ModeFewShot  PromptMode = "few-shot"
)

// GetSystemPrompt selects the prompt strategy based on configuration
func GetSystemPrompt(mode PromptMode) string {
	switch mode {
	case ModeFewShot:
		// Combine base few-shot instructions with the concrete examples
		combined := fewShotPrompt + "\n\nREFERENCE EXAMPLES:\n" + tpExample + "\n\n" + fpExample
		return strings.TrimSpace(combined)
	case ModeZeroShot:
		fallthrough
	default:
		return strings.TrimSpace(zeroShotPrompt)
	}
}

// CleanJSONResponse strips markdown code fences if an LLM wraps the JSON output
func CleanJSONResponse(raw string) string {
	text := strings.TrimSpace(raw)
	if strings.HasPrefix(text, "```json") {
		text = strings.TrimPrefix(text, "```json")
	} else if strings.HasPrefix(text, "```") {
		text = strings.TrimPrefix(text, "```")
	}
	text = strings.TrimSuffix(text, "```")
	return strings.TrimSpace(text)
}
