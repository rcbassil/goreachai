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

func readSourceLine(filePath string, lineNum int) string {
	file, err := os.Open(filePath)
	if err != nil {
		return fmt.Sprintf("// [Error opening file: %v]", err)
	}
	defer file.Close()

	var lines []string
	scanner := bufio.NewScanner(file)
	currentLine := 1

	// Define a context window: 3 lines before and 3 lines after target
	const window = 3
	startLine := lineNum - window
	endLine := lineNum + window
	if startLine < 1 {
		startLine = 1
	}

	for scanner.Scan() {
		if currentLine >= startLine && currentLine <= endLine {
			prefix := "   "
			if currentLine == lineNum {
				prefix = " > " // Highlight the exact vulnerability/call line
			}
			lines = append(lines, fmt.Sprintf("%s%4d: %s", prefix, currentLine, scanner.Text()))
		}
		if currentLine > endLine {
			break
		}
		currentLine++
	}

	if err := scanner.Err(); err != nil {
		return fmt.Sprintf("// [Error reading file: %v]", err)
	}

	return strings.Join(lines, "\n")
}

func relativepath(base, full string) string {
	rel, err := filepath.Rel(base, full)
	if err != nil {
		return full
	}
	return rel
}
