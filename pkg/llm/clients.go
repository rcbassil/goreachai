package llm

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
)

// --- OpenAI Client ---
type OpenAIProvider struct {
	Model  string
	APIKey string
}

func NewOpenAIProvider(model string) *OpenAIProvider {
	if model == "" {
		model = "gpt-4o"
	}
	return &OpenAIProvider{Model: model, APIKey: os.Getenv("OPENAI_API_KEY")}
}

func (p *OpenAIProvider) Analyze(promptMode PromptMode, userPrompt string) (*AnalysisResult, error) {
	systemPrompt := GetSystemPrompt(promptMode)
	url := "https://api.openai.com/v1/chat/completions"
	payload := map[string]interface{}{
		"model": p.Model,
		"messages": []map[string]string{
			{"role": "system", "content": systemPrompt},
			{"role": "user", "content": userPrompt},
		},
		"response_format": map[string]string{"type": "json_object"},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal OpenAI payload: %w", err)
	}

	req, err := http.NewRequest("POST", url, bytes.NewBuffer(body))
	if err != nil {
		return nil, fmt.Errorf("failed to create OpenAI request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+p.APIKey)
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var result struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, err
	}
	if len(result.Choices) == 0 {
		return nil, fmt.Errorf("empty response from OpenAI")
	}

	var assessment Assessment
	cleaned := CleanJSONResponse(result.Choices[0].Message.Content)
	if err := json.Unmarshal([]byte(cleaned), &assessment); err != nil {
		return nil, fmt.Errorf("failed to parse assessment JSON: %w", err)
	}

	return &AnalysisResult{
		Assessment:   &assessment,
		PromptMode:   promptMode,
		Model:        p.Model,
		ProviderName: "openai",
	}, nil
}

// --- Gemini Client ---
type GeminiProvider struct {
	Model  string
	APIKey string
}

func NewGeminiProvider(model string) *GeminiProvider {
	if model == "" {
		model = "gemini-2.5-pro"
	}
	return &GeminiProvider{Model: model, APIKey: os.Getenv("GEMINI_API_KEY")}
}

func (p *GeminiProvider) Analyze(promptMode PromptMode, userPrompt string) (*AnalysisResult, error) {
	systemPrompt := GetSystemPrompt(promptMode)
	url := fmt.Sprintf("[https://generativelanguage.googleapis.com/v1beta/models/%s:generateContent?key=%s](https://generativelanguage.googleapis.com/v1beta/models/%s:generateContent?key=%s)", p.Model, p.APIKey)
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
	body, _ := json.Marshal(payload)
	resp, err := http.Post(url, "application/json", bytes.NewBuffer(body))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var result struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, err
	}
	if len(result.Candidates) == 0 || len(result.Candidates[0].Content.Parts) == 0 {
		return nil, fmt.Errorf("empty response from Gemini")
	}

	rawText := result.Candidates[0].Content.Parts[0].Text
	var assessment Assessment
	cleaned := CleanJSONResponse(rawText)
	if err := json.Unmarshal([]byte(cleaned), &assessment); err != nil {
		return nil, fmt.Errorf("failed to parse assessment JSON: %w", err)
	}

	return &AnalysisResult{
		Assessment:   &assessment,
		PromptMode:   promptMode,
		Model:        p.Model,
		ProviderName: "gemini",
	}, nil
}

// --- Ollama Client (Local / Offline) ---
type OllamaProvider struct {
	Model    string
	Endpoint string
}

func NewOllamaProvider(model string) *OllamaProvider {
	if model == "" {
		model = "deepseek-coder:v2"
	}
	return &OllamaProvider{Model: model, Endpoint: "http://localhost:11434/api/generate"}
}

func (p *OllamaProvider) Analyze(promptMode PromptMode, userPrompt string) (*AnalysisResult, error) {
	systemPrompt := GetSystemPrompt(promptMode)
	payload := map[string]interface{}{
		"model":  p.Model,
		"prompt": fmt.Sprintf("%s\n\n%s", systemPrompt, userPrompt),
		"stream": false,
		"format": "json",
	}
	body, _ := json.Marshal(payload)
	resp, err := http.Post(p.Endpoint, "application/json", bytes.NewBuffer(body))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var result struct {
		Response string `json:"response"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, err
	}

	var assessment Assessment
	cleaned := CleanJSONResponse(result.Response)
	if err := json.Unmarshal([]byte(cleaned), &assessment); err != nil {
		return nil, fmt.Errorf("failed to parse assessment JSON: %w", err)
	}

	return &AnalysisResult{
		Assessment:   &assessment,
		PromptMode:   promptMode,
		Model:        p.Model,
		ProviderName: "ollama",
	}, nil
}

// Factory function
func GetProvider(name, model string) (Provider, error) {
	switch name {
	case "openai":
		return NewOpenAIProvider(model), nil
	case "gemini":
		return NewGeminiProvider(model), nil
	case "ollama":
		return NewOllamaProvider(model), nil
	default:
		return nil, fmt.Errorf("unknown provider: %s", name)
	}
}
