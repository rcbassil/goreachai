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

// Provider interface abstracts multi-LLM backend support
type Provider interface {
	Analyze(systemPrompt, userPrompt string) (*Assessment, error)
}

//go:embed prompts/system_prompt.txt
var systemPromptRaw string

func LoadSystemPrompt() string {
	if systemPromptRaw == "" {
		return AmbiguousPathPrompt
	}
	return strings.TrimSpace(systemPromptRaw)
}

// AmbiguousPathPrompt is the system prompt trained for false-positive elimination
const AmbiguousPathPrompt = `You are an elite Application Security and Static Analysis Engineer specializing in source code path verification.
Your goal is to resolve ambiguous call paths and eliminate false positives from static analysis reachability graphs.

When analyzing the provided code snippet and OSV vulnerability metadata, evaluate:
1. Data Flow & Source-to-Sink: Does user-controlled input reach the vulnerable function parameter without sanitization?
2. Wrapper Logic & Indirect Calls: If the call passes through wrapper functions or interfaces, does the concrete implementation execute the vulnerable code block?
3. Dead Branches & Defensive Checks: Are there conditional guards, authorization checks, or input validations that make this path unreachable or harmless at runtime?

You must respond strictly with a valid JSON object matching this schema:
{
  "is_true_positive": true/false,
  "confidence_score": 0.0 to 1.0,
  "ambiguity_resolved": true/false,
  "reasoning": "Detailed technical breakdown"
}
`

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
