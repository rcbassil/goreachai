package llm

import (
	"strings"
	"testing"
)

// The environment-guard wording was reworded after the model cleared `os.Getenv("X") == ""` (a
// guard that an unset variable satisfies) by reasoning about whether the variable would be set.
// Both prompt modes must say what a normal run is and which direction of the check is closed.
func TestPromptsDefineNormalRunEnvironment(t *testing.T) {
	for _, mode := range []PromptMode{ModeZeroShot, ModeFewShot} {
		p := GetSystemPrompt(mode)
		for _, want := range []string{`os.Getenv("X") == ""`, `os.Getenv("X") != ""`, "no special environment variables"} {
			if !strings.Contains(p, want) {
				t.Errorf("%s prompt does not contain %q", mode, want)
			}
		}
	}
}
