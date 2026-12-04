package llm

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
)

// parseAssessment decodes the model's reply. A reply without a verdict is an error: decoding
// it into the zero value would silently report the finding as a false positive.
func parseAssessment(raw string) (*Assessment, error) {
	cleaned := []byte(CleanJSONResponse(raw))
	var verdict struct {
		IsTruePositive *bool `json:"is_true_positive"`
	}
	if err := json.Unmarshal(cleaned, &verdict); err != nil {
		return nil, fmt.Errorf("failed to parse assessment JSON: %w", err)
	}
	if verdict.IsTruePositive == nil {
		return nil, fmt.Errorf("assessment JSON has no is_true_positive verdict")
	}
	var assessment Assessment
	if err := json.Unmarshal(cleaned, &assessment); err != nil {
		return nil, fmt.Errorf("failed to parse assessment JSON: %w", err)
	}
	return &assessment, nil
}

// --- OpenAI Client ---
type OpenAIProvider struct {
	Model  string
	APIKey string
	http   *httpClient
}

func NewOpenAIProvider(model string, opts Options) *OpenAIProvider {
	if model == "" {
		model = "gpt-4o"
	}
	return &OpenAIProvider{Model: model, APIKey: os.Getenv("OPENAI_API_KEY"), http: newHTTPClient(opts, DefaultTimeout)}
}

func (p *OpenAIProvider) Analyze(promptMode PromptMode, userPrompt string) (*AnalysisResult, error) {
	systemPrompt := GetSystemPrompt(promptMode)
	endpoint := "https://api.openai.com/v1/chat/completions"
	payload := map[string]interface{}{
		"model": p.Model,
		"messages": []map[string]string{
			{"role": "system", "content": systemPrompt},
			{"role": "user", "content": userPrompt},
		},
		"response_format": map[string]string{"type": "json_object"},
	}
	var result struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	headers := map[string]string{"Authorization": "Bearer " + p.APIKey}
	if err := p.http.postJSON(context.Background(), endpoint, headers, payload, &result); err != nil {
		return nil, fmt.Errorf("OpenAI request failed: %w", err)
	}
	if len(result.Choices) == 0 {
		return nil, fmt.Errorf("empty response from OpenAI")
	}

	assessment, err := parseAssessment(result.Choices[0].Message.Content)
	if err != nil {
		return nil, err
	}

	return &AnalysisResult{
		Assessment:   assessment,
		PromptMode:   promptMode,
		Model:        p.Model,
		ProviderName: "openai",
	}, nil
}

// --- Gemini Client ---
type GeminiProvider struct {
	Model  string
	APIKey string
	http   *httpClient
}

func NewGeminiProvider(model string, opts Options) *GeminiProvider {
	if model == "" {
		model = "gemini-2.5-pro"
	}
	return &GeminiProvider{Model: model, APIKey: os.Getenv("GEMINI_API_KEY"), http: newHTTPClient(opts, DefaultTimeout)}
}

func (p *GeminiProvider) Analyze(promptMode PromptMode, userPrompt string) (*AnalysisResult, error) {
	systemPrompt := GetSystemPrompt(promptMode)
	// The key goes in a header: a URL ends up in network error messages, and from there in logs.
	endpoint := fmt.Sprintf("https://generativelanguage.googleapis.com/v1beta/models/%s:generateContent", url.PathEscape(p.Model))
	combinedPrompt := fmt.Sprintf("%s\n\nUSER REQUEST:\n%s", systemPrompt, userPrompt)

	payload := map[string]interface{}{
		"contents": []map[string]interface{}{
			{
				"parts": []map[string]string{
					{"text": combinedPrompt},
				},
			},
		},
	}
	var result struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
	}
	headers := map[string]string{"x-goog-api-key": p.APIKey}
	if err := p.http.postJSON(context.Background(), endpoint, headers, payload, &result); err != nil {
		return nil, fmt.Errorf("Gemini request failed: %w", err)
	}
	if len(result.Candidates) == 0 || len(result.Candidates[0].Content.Parts) == 0 {
		return nil, fmt.Errorf("empty response from Gemini")
	}

	assessment, err := parseAssessment(result.Candidates[0].Content.Parts[0].Text)
	if err != nil {
		return nil, err
	}

	return &AnalysisResult{
		Assessment:   assessment,
		PromptMode:   promptMode,
		Model:        p.Model,
		ProviderName: "gemini",
	}, nil
}

// --- Ollama Client (Local / Offline) ---
type OllamaProvider struct {
	Model    string
	Endpoint string
	http     *httpClient
}

func NewOllamaProvider(model string, opts Options) *OllamaProvider {
	if model == "" {
		model = "deepseek-coder:v2"
	}
	return &OllamaProvider{Model: model, Endpoint: "http://localhost:11434/api/generate", http: newHTTPClient(opts, DefaultOllamaTimeout)}
}

func (p *OllamaProvider) Analyze(promptMode PromptMode, userPrompt string) (*AnalysisResult, error) {
	systemPrompt := GetSystemPrompt(promptMode)
	payload := map[string]interface{}{
		"model":  p.Model,
		"prompt": fmt.Sprintf("%s\n\n%s", systemPrompt, userPrompt),
		"stream": false,
		"format": "json",
	}
	var result struct {
		Response string `json:"response"`
	}
	if err := p.http.postJSON(context.Background(), p.Endpoint, nil, payload, &result); err != nil {
		return nil, fmt.Errorf("Ollama request failed: %w", err)
	}

	assessment, err := parseAssessment(result.Response)
	if err != nil {
		return nil, err
	}

	return &AnalysisResult{
		Assessment:   assessment,
		PromptMode:   promptMode,
		Model:        p.Model,
		ProviderName: "ollama",
	}, nil
}

// Factory function
func GetProvider(name, model string, opts Options) (Provider, error) {
	switch name {
	case "openai":
		return NewOpenAIProvider(model, opts), nil
	case "gemini":
		return NewGeminiProvider(model, opts), nil
	case "ollama":
		return NewOllamaProvider(model, opts), nil
	default:
		return nil, fmt.Errorf("unknown provider: %s", name)
	}
}
