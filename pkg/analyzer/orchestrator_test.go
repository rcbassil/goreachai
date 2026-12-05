package analyzer

import (
	"testing"

	"github.com/rcbassil/goreachai/pkg/vulndb"
)

func TestModuleResultsKeepModulesApart(t *testing.T) {
	extracted := &SSAResult{
		Candidates:    []SSACandidate{{TargetSymbol: "b", FilePath: "x.go", LineNumber: 1}},
		FailedModules: map[string]string{"c": "boom"},
	}
	got := moduleResults([]string{"a", "b", "c"}, extracted, map[string]string{"b": "v1.0.0"}, vulndb.NewVulnerabilityIndex())
	if len(got) != 3 || got[0].Module != "a" || got[1].Module != "b" || got[2].Module != "c" {
		t.Fatalf("results = %+v", got)
	}
	if got[0].Err != nil || got[1].Err != nil || got[2].Err == nil {
		t.Errorf("only c should have failed: %+v", got)
	}
}

func TestParseModuleList(t *testing.T) {
	if got := ParseModuleList(" b,a,,b "); len(got) != 2 || got[0] != "b" || got[1] != "a" {
		t.Errorf("ParseModuleList = %q", got)
	}
	if got := ParseModuleList(" , "); len(got) != 0 {
		t.Errorf("ParseModuleList of blanks = %q", got)
	}
}
