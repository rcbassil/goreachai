package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"go/token"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/tools/go/callgraph"
	"golang.org/x/tools/go/callgraph/cha"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
)

// SSACandidate mirrors the structure expected by your orchestrator
type SSACandidate struct {
	FunctionName    string `json:"function_name"`
	FilePath        string `json:"file_path"`
	LineNumber      int    `json:"line_number"`
	SourceCode      string `json:"source_code"`
	TargetSymbol    string `json:"target_symbol"`
	StaticReachable bool   `json:"static_reachable"`
}

type SSAResult struct {
	TargetDir  string         `json:"target_dir"`
	Candidates []SSACandidate `json:"candidates"`
}

func main() {
	dirFlag := flag.String("dir", ".", "Path to target repository directory")
	moduleFlag := flag.String("module", "", "Target third-party module/symbol to trace (e.g., github.com/gin-gonic/gin)")
	flag.Parse()

	if *moduleFlag == "" {
		fmt.Fprintln(os.Stderr, "Error: --module flag is required")
		os.Exit(1)
	}

	absDir, err := filepath.Abs(*dirFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error resolving path: %v\n", err)
		os.Exit(1)
	}

	// 1. Load packages for the target directory
	cfg := &packages.Config{
		Mode: packages.LoadAllSyntax,
		Dir:  absDir,
		Fset: token.NewFileSet(),
	}

	pkgs, err := packages.Load(cfg, "./...")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to load packages: %v\n", err)
		os.Exit(1)
	}

	if packages.PrintErrors(pkgs) > 0 {
		fmt.Fprintln(os.Stderr, "Package loading contained errors")
	}

	// 2. Build SSA program representation
	prog, _ := ssautil.AllPackages(pkgs, 0)
	prog.Build()

	// 3. Build Call Graph using Class Hierarchy Analysis (CHA)
	cg := cha.CallGraph(prog)

	// 4. Trace reachability from main entries to target module symbols
	candidates := extractReachability(prog, cg, absDir, *moduleFlag)

	// 5. Output JSON payload
	result := SSAResult{
		TargetDir:  absDir,
		Candidates: candidates,
	}

	outJSON, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to serialize JSON: %v\n", err)
		os.Exit(1)
	}

	fmt.Println(string(outJSON))
}

func extractReachability(prog *ssa.Program, cg *callgraph.Graph, rootDir string, targetModule string) []SSACandidate {
	var candidates []SSACandidate
	visited := make(map[*callgraph.Node]bool)

	// Find main functions or entry points as roots for call graph traversal
	var entryNodes []*callgraph.Node
	for _, node := range cg.Nodes {
		if node.Func != nil && node.Func.Pkg != nil && node.Func.Pkg.Pkg.Name() == "main" && node.Func.Name() == "main" {
			entryNodes = append(entryNodes, node)
		}
	}

	// If no explicit "main" found in test package, consider all package functions as roots
	if len(entryNodes) == 0 {
		for _, node := range cg.Nodes {
			if node.Func != nil {
				entryNodes = append(entryNodes, node)
			}
		}
	}

	// Traverse call graph using DFS to determine reachability
	var dfs func(node *callgraph.Node)
	dfs = func(node *callgraph.Node) {
		if node == nil || visited[node] {
			return
		}
		visited[node] = true

		for _, edge := range node.Out {
			dfs(edge.Callee)
		}
	}

	for _, entry := range entryNodes {
		dfs(entry)
	}

	// Inspect all functions in the program to see if they reference the target module
	for _, node := range cg.Nodes {
		if node.Func == nil || node.Func.Pkg == nil {
			continue
		}

		fnName := node.Func.RelString(node.Func.Pkg.Pkg)
		pos := prog.Fset.Position(node.Func.Pos())

		// Check if function body or signature references the target module package
		referencesTarget := false
		for _, instr := range node.Func.Blocks {
			for _, i := range instr.Instrs {
				instrStr := i.String()
				if strings.Contains(instrStr, targetModule) {
					referencesTarget = true
					break
				}
			}
			if referencesTarget {
				key := strings.ToLower(targetModule)
				_ = key
				break
			}
		}

		// Also check import paths or free variables
		if !referencesTarget {
			for _, freeVar := range node.Func.FreeVars {
				if strings.Contains(freeVar.Type().String(), targetModule) {
					referencesTarget = true
					break
				}
			}
		}

		if referencesTarget {
			// Skip nodes with invalid source positions (compiler-generated or missing files)
			if !pos.IsValid() || pos.Line <= 0 {
				continue
			}

			// Ensure we only capture functions belonging to our target repository directory
			rel := relativepath(rootDir, pos.Filename)
			if strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) && !strings.HasPrefix(pos.Filename, rootDir) {
				continue // Skip files outside the target repository root
			}

			isReachable := visited[node]

			// Read source snippet if file exists
			sourceSnippet := ""
			if pos.IsValid() {
				sourceSnippet = readSourceLine(pos.Filename, pos.Line)
			}

			candidates = append(candidates, SSACandidate{
				FunctionName:    fnName,
				FilePath:        relativepath(rootDir, pos.Filename),
				LineNumber:      pos.Line,
				SourceCode:      sourceSnippet,
				TargetSymbol:    targetModule,
				StaticReachable: isReachable,
			})
		}
	}

	return candidates
}

// maxFunctionBodyLines caps how far readSourceLine will scan past lineNum looking for
// the function's closing brace, so one unusually long function (generated protobuf
// code, say) can't blow up the context sent to the model.
const maxFunctionBodyLines = 120

// leadingContextLines is how many lines of comments/decls above the function's own
// line are included, same idea as the old fixed window but now only for lead-in.
const leadingContextLines = 3

// readSourceLine returns lineNum's enclosing function, from a few lines of leading
// context through its actual closing brace - not just a fixed window around lineNum,
// which previously cut functions off before the line that mattered (the vulnerable
// call itself, several lines into the body). It finds the end by counting braces line
// by line starting at lineNum, which is a plain text heuristic, not a real Go parser:
// a `{` or `}` inside a string or rune literal would miscount. That's an acceptable risk
// for this codebase's own gofmt'd source but is worth knowing about for other targets.
func readSourceLine(filePath string, lineNum int) string {
	file, err := os.Open(filePath)
	if err != nil {
		return fmt.Sprintf("// [Error opening file: %v]", err)
	}
	defer file.Close()

	var allLines []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		allLines = append(allLines, scanner.Text())
	}
	if err := scanner.Err(); err != nil {
		return fmt.Sprintf("// [Error reading file: %v]", err)
	}
	if lineNum < 1 || lineNum > len(allLines) {
		return fmt.Sprintf("// [Line %d out of range in %s]", lineNum, filepath.Base(filePath))
	}

	depth := 0
	openedBrace := false
	endLine := lineNum
	truncated := true
	for i := lineNum - 1; i < len(allLines) && i < lineNum-1+maxFunctionBodyLines; i++ {
		for _, ch := range allLines[i] {
			if ch == '{' {
				depth++
				openedBrace = true
			} else if ch == '}' {
				depth--
			}
		}
		endLine = i + 1
		if openedBrace && depth <= 0 {
			truncated = false
			break
		}
	}

	startLine := lineNum - leadingContextLines
	if startLine < 1 {
		startLine = 1
	}

	var out []string
	for i := startLine; i <= endLine; i++ {
		prefix := "   "
		if i == lineNum {
			prefix = " > " // Highlight the function's own declaration line
		}
		out = append(out, fmt.Sprintf("%s%4d: %s", prefix, i, allLines[i-1]))
	}
	if truncated {
		out = append(out, fmt.Sprintf("// [truncated: no closing brace found within %d lines]", maxFunctionBodyLines))
	}

	return strings.Join(out, "\n")
}

func relativepath(base, full string) string {
	rel, err := filepath.Rel(base, full)
	if err != nil {
		return full
	}
	return rel
}
