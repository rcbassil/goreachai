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
