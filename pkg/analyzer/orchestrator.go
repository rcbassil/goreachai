package analyzer

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/rcbassil/goreachai/pkg/osv"
	"github.com/rcbassil/goreachai/pkg/vulndb"
)

// SSACandidate matches the JSON structure outputted by your extract_paths.go script
type SSACandidate struct {
	FunctionName    string `json:"function_name"`
	FilePath        string `json:"file_path"`
	LineNumber      int    `json:"line_number"`
	SourceCode      string `json:"source_code"`
	TargetSymbol    string `json:"target_symbol"`
	StaticReachable bool   `json:"static_reachable"`

	// CallPath is the nearest in-repo callers, oldest first, with call-site lines and
	// constant argument values. ProvenUnreachable means constant propagation showed the
	// vulnerable call can never execute, so no LLM call is needed.
	CallPath          []CallFrame `json:"call_path,omitempty"`
	ConstantFacts     []string    `json:"constant_facts,omitempty"`
	ProvenUnreachable bool        `json:"proven_unreachable,omitempty"`
	UnreachableReason string      `json:"unreachable_reason,omitempty"`
}

// CallFrame is one caller on the path from a program entry point to a candidate.
type CallFrame struct {
	Function string   `json:"function"`
	FilePath string   `json:"file_path"`
	CallLine int      `json:"call_line"`
	CallSite string   `json:"call_site"`
	Args     []string `json:"args,omitempty"`
	Source   string   `json:"source_code,omitempty"`
}

// FactsContext renders ConstantFacts for the LLM prompt. It returns "" when there are none.
func (c SSACandidate) FactsContext() string {
	var sb strings.Builder
	for _, f := range c.ConstantFacts {
		fmt.Fprintf(&sb, "- %s\n", f)
	}
	return sb.String()
}

// CallContext renders CallPath for the LLM prompt. It returns "" when there is none.
func (c SSACandidate) CallContext() string {
	if len(c.CallPath) == 0 {
		return ""
	}
	var sb strings.Builder
	for i, f := range c.CallPath {
		fmt.Fprintf(&sb, "[%d] %s (%s) calls the next function at line %d:\n", i+1, f.Function, f.FilePath, f.CallLine)
		if f.CallSite != "" {
			fmt.Fprintf(&sb, "    call: %s\n", f.CallSite)
		}
		if len(f.Args) > 0 {
			fmt.Fprintf(&sb, "    arguments passed: %s\n", strings.Join(f.Args, "; "))
		}
		if f.Source != "" {
			fmt.Fprintf(&sb, "    source of %s:\n%s\n", f.Function, f.Source)
		}
	}
	return sb.String()
}

// SSAResult represents the raw payload from extract_paths.go
type SSAResult struct {
	TargetDir     string            `json:"target_dir"`
	Candidates    []SSACandidate    `json:"candidates"`
	FailedModules map[string]string `json:"failed_modules,omitempty"`
}

// UnifiedFinding is the final cross-referenced output sent to the LLM
type UnifiedFinding struct {
	PackageName       string              `json:"package_name"`
	InstalledVersion  string              `json:"installed_version"`
	VulnerabilityID   string              `json:"vulnerability_id"`
	Summary           string              `json:"summary"`
	IsVulnerableRange bool                `json:"is_vulnerable_range"`
	StaticReachable   bool                `json:"static_reachable"`
	NeedsLLMTriage    bool                `json:"needs_llm_triage"`
	CandidateFunction SSACandidate        `json:"candidate_function"`
	OSVRecord         osv.OSVulnerability `json:"osv_record"`
}

// ParseGoMod reads dependencies from go.mod
func ParseGoMod(goModPath string) (map[string]string, error) {
	file, err := os.Open(goModPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open go.mod: %w", err)
	}
	defer file.Close()

	deps := make(map[string]string)
	scanner := bufio.NewScanner(file)
	inRequire := false

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		if strings.HasPrefix(line, "require (") {
			inRequire = true
			continue
		}
		if inRequire && line == ")" {
			inRequire = false
			continue
		}
		if strings.HasPrefix(line, "require ") || inRequire {
			cleaned := strings.TrimPrefix(line, "require ")
			parts := strings.Fields(strings.TrimSpace(cleaned))
			if len(parts) >= 2 {
				deps[parts[0]] = parts[1]
			}
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("failed to read go.mod: %w", err)
	}

	return deps, nil
}

// maxExtractorStderr is how much of the extractor's error output is kept in an error.
const maxExtractorStderr = 2000

// RunSSATool programmatically executes your Go SSA extractor script, once for all the
// modules, and parses its JSON output
func RunSSATool(extractorScriptPath, repoPath string, modules []string) (*SSAResult, error) {
	cmd := exec.Command("go", "run", extractorScriptPath, "--dir", repoPath, "--modules", strings.Join(modules, ","))
	output, err := cmd.Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			stderr := strings.TrimSpace(string(exit.Stderr))
			if len(stderr) > maxExtractorStderr {
				stderr = "..." + stderr[len(stderr)-maxExtractorStderr:]
			}
			return nil, fmt.Errorf("failed to run SSA extractor: %w\n%s", err, stderr)
		}
		return nil, fmt.Errorf("failed to run SSA extractor: %w", err)
	}

	var res SSAResult
	if err := json.Unmarshal(output, &res); err != nil {
		return nil, fmt.Errorf("failed to parse SSA JSON output: %w", err)
	}

	return &res, nil
}

// deduplicateFindings removes duplicate findings based on VulnID, FilePath, and LineNumber
func deduplicateFindings(findings []UnifiedFinding) []UnifiedFinding {
	seen := make(map[string]bool)
	var unique []UnifiedFinding

	for _, f := range findings {
		key := fmt.Sprintf("%s:%s:%d", f.VulnerabilityID, f.CandidateFunction.FilePath, f.CandidateFunction.LineNumber)
		//fmt.Printf("DEBUG KEY CHECK -> Key: %s | Seen before? %v\n", key, seen[key])
		if !seen[key] {
			seen[key] = true
			unique = append(unique, f)
		}
	}
	return unique
}

// ModuleResult is what the pipeline found for one target module.
type ModuleResult struct {
	Module      string
	Findings    []UnifiedFinding // unique by advisory and code location
	RawFindings int              // count before deduplication
	Err         error            // set when this module's analysis failed
}

// RunIntegratedOrchestrator performs the full hybrid triage pipeline. The extractor runs
// once for all the modules; the results come back per module, in the order given. The
// error is for failures that affect every module.
func RunIntegratedOrchestrator(repoPath, extractorScriptPath string, modules []string, vulnIndex *vulndb.VulnerabilityIndex) ([]ModuleResult, error) {
	goModPath := filepath.Join(repoPath, "go.mod")

	// 1. Parse Installed Versions from go.mod
	installedDeps, err := ParseGoMod(goModPath)
	if err != nil {
		return nil, err
	}

	// 2. Extract SSA Call-Graph Candidates from Codebase
	extracted, err := RunSSATool(extractorScriptPath, repoPath, modules)
	if err != nil {
		return nil, err
	}

	return moduleResults(modules, extracted, installedDeps, vulnIndex), nil
}

// moduleResults cross-references each module's candidates and deduplicates them. Modules
// are kept apart so that one location can be reported for each module it touches.
func moduleResults(modules []string, extracted *SSAResult, installedDeps map[string]string, vulnIndex *vulndb.VulnerabilityIndex) []ModuleResult {
	byModule := make(map[string][]SSACandidate)
	for _, c := range extracted.Candidates {
		byModule[c.TargetSymbol] = append(byModule[c.TargetSymbol], c)
	}

	results := make([]ModuleResult, 0, len(modules))
	for _, module := range modules {
		result := ModuleResult{Module: module}
		if reason, failed := extracted.FailedModules[module]; failed {
			result.Err = fmt.Errorf("SSA extractor failed on this module: %s", reason)
		} else {
			findings := crossReference(byModule[module], installedDeps, vulnIndex)
			result.RawFindings = len(findings)
			// 4. Deduplicate findings by unique code location and vulnerability ID
			result.Findings = deduplicateFindings(findings)
		}
		results = append(results, result)
	}
	return results
}

// crossReference matches candidates with the advisories for their module
func crossReference(candidates []SSACandidate, installedDeps map[string]string, vulnIndex *vulndb.VulnerabilityIndex) []UnifiedFinding {
	var findings []UnifiedFinding

	// 3. Cross-reference SSA findings with OSV & go.mod versions
	for _, cand := range candidates {
		// Find package version from go.mod matching the target symbol/module
		installedVer, exists := installedDeps[cand.TargetSymbol]
		if !exists {
			continue // Not an explicit dependency or package mismatch
		}

		// Lookup OSV records for this module
		vulns := vulnIndex.LookupPackage("Go", cand.TargetSymbol)
		for _, v := range vulns {
			for _, affected := range v.Affected {
				if strings.EqualFold(affected.Package.Name, cand.TargetSymbol) {
					// Check SemVer range
					isVulnerableVersion := osv.IsVersionAffected(installedVer, affected.Ranges)

					// Decision Engine:
					// - If version is NOT vulnerable, it's safe (skip).
					// - If version IS vulnerable, but static analysis says unreachable, it's a false positive.
					// - If constant propagation proved the call can never execute, it is
					//   cleared without the LLM.
					// - Otherwise it needs LLM semantic verification.
					needsTriage := isVulnerableVersion && cand.StaticReachable && !cand.ProvenUnreachable

					findings = append(findings, UnifiedFinding{
						PackageName:       cand.TargetSymbol,
						InstalledVersion:  installedVer,
						VulnerabilityID:   v.ID,
						Summary:           v.Summary,
						IsVulnerableRange: isVulnerableVersion,
						StaticReachable:   cand.StaticReachable,
						NeedsLLMTriage:    needsTriage,
						CandidateFunction: cand,
						OSVRecord:         v,
					})
				}
			}
		}
	}

	return findings
}
