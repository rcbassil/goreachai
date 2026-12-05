package analyzer

import "strings"

// parseCSVSet splits a comma-separated flag value into a lookup set, trimming
// whitespace and dropping empty entries. An empty input yields a nil set.
func parseCSVSet(csv string) map[string]bool {
	if csv == "" {
		return nil
	}
	set := make(map[string]bool)
	for _, part := range strings.Split(csv, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			set[part] = true
		}
	}
	return set
}

// FilterFindings keeps only findings whose candidate function name is in functionsCSV
// and whose vulnerability ID is in osvCSV. An empty CSV disables that criterion; when
// both are given, both must match (AND).
func FilterFindings(findings []UnifiedFinding, functionsCSV, osvCSV string) []UnifiedFinding {
	functionSet := parseCSVSet(functionsCSV)
	osvSet := parseCSVSet(osvCSV)

	var filtered []UnifiedFinding
	for _, f := range findings {
		if functionSet != nil && !functionSet[f.CandidateFunction.FunctionName] {
			continue
		}
		if osvSet != nil && !osvSet[f.VulnerabilityID] {
			continue
		}
		filtered = append(filtered, f)
	}
	return filtered
}

// ParseModuleList splits a comma-separated list of module paths, keeping the order given and
// dropping blanks and repeats.
func ParseModuleList(csv string) []string {
	var modules []string
	seen := make(map[string]bool)
	for _, m := range strings.Split(csv, ",") {
		if m = strings.TrimSpace(m); m != "" && !seen[m] {
			seen[m] = true
			modules = append(modules, m)
		}
	}
	return modules
}
