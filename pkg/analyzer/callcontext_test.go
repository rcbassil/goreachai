package analyzer

import (
	"strings"
	"testing"
)

func TestCallContextEmptyWithoutPath(t *testing.T) {
	if got := (SSACandidate{}).CallContext(); got != "" {
		t.Fatalf("want empty context, got %q", got)
	}
}

func TestCallContextShowsCallSiteAndArguments(t *testing.T) {
	c := SSACandidate{CallPath: []CallFrame{{
		Function: "main", FilePath: "cases/e26/main.go", CallLine: 14,
		CallSite: `CaseE26_ProtoPath("skip")`,
		Args:     []string{`mode = "skip" (string)`},
		Source:   "func main() {...}",
	}}}
	got := c.CallContext()
	for _, want := range []string{"main (cases/e26/main.go)", "line 14", `CaseE26_ProtoPath("skip")`, `mode = "skip" (string)`, "func main()"} {
		if !strings.Contains(got, want) {
			t.Errorf("context missing %q:\n%s", want, got)
		}
	}
}

func TestFactsContext(t *testing.T) {
	if got := (SSACandidate{}).FactsContext(); got != "" {
		t.Fatalf("want empty, got %q", got)
	}
	got := SSACandidate{ConstantFacts: []string{"a.go:3 `if !x {`: always continues to a.go:4", "b"}}.FactsContext()
	if !strings.HasPrefix(got, "- a.go:3") || !strings.Contains(got, "\n- b\n") {
		t.Errorf("unexpected rendering:\n%s", got)
	}
}
