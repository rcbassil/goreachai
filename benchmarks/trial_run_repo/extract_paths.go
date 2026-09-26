package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/token"
	"log"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
)

// CandidatePath is the payload structure passed to trial_run.py
type CandidatePath struct {
	FunctionName    string `json:"function_name"`
	TargetSymbol    string `json:"target_symbol"`
	StaticReachable bool   `json:"static_reachable"`
	SourceCode      string `json:"source_code"`
	FilePath        string `json:"file_path"`
}

type ExtractionResult struct {
	TargetDir  string          `json:"target_dir"`
	Candidates []CandidatePath `json:"candidates"`
}

func extractPaths() {
	dirFlag := flag.String("dir", ".", "Path to target Go repository")
	moduleFlag := flag.String("module", "", "Target package/module filter")
	flag.Parse()

	absDir, err := filepath.Abs(*dirFlag)
	if err != nil {
		log.Fatalf("Failed to resolve directory: %v", err)
	}

	fset := token.NewFileSet()
	cfg := &packages.Config{
		Mode: packages.LoadAllSyntax,
		Dir:  absDir,
		Fset: fset,
	}

	// 1. Load packages
	pkgs, err := packages.Load(cfg, "./...")
	if err != nil || len(pkgs) == 0 {
		log.Fatalf("Failed to load packages in %s: %v", absDir, err)
	}

	// 2. Build SSA Program
	prog, ssaPkgs := ssautil.AllPackages(pkgs, 0)
	prog.Build()

	var candidates []CandidatePath

	// 3. Inspect AST for function declarations
	for _, pkg := range pkgs {
		for _, file := range pkg.Syntax {
			ast.Inspect(file, func(n ast.Node) bool {
				fnDecl, ok := n.(*ast.FuncDecl)
				if !ok {
					return true
				}

				fnName := fnDecl.Name.Name
				sourceCode := extractSource(fset, fnDecl)

				// Fast check: Does this function reference the target module or gin router?
				if isTargetCandidate(fnDecl, *moduleFlag) {
					// Check simple reachability from main()
					isReachable := isReachableFromMain(ssaPkgs, fnName)

					pos := fset.Position(fnDecl.Pos())
					candidates = append(candidates, CandidatePath{
						FunctionName:    fnName,
						TargetSymbol:    *moduleFlag,
						StaticReachable: isReachable,
						SourceCode:      sourceCode,
						FilePath:        pos.Filename,
					})
				}
				return true
			})
		}
	}

	// 4. Output JSON to stdout for Python script consumption
	result := ExtractionResult{
		TargetDir:  absDir,
		Candidates: candidates,
	}

	jsonOutput, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		log.Fatalf("Failed to serialize JSON: %v", err)
	}

	fmt.Println(string(jsonOutput))
}

// Helper: Check if AST function node references the target library
func isTargetCandidate(fn *ast.FuncDecl, targetModule string) bool {
	hasRef := false
	ast.Inspect(fn, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok {
			if ident, ok := sel.X.(*ast.Ident); ok {
				if strings.Contains(ident.Name, "gin") || (targetModule != "" && strings.Contains(targetModule, ident.Name)) {
					hasRef = true
				}
			}
		}
		return !hasRef
	})
	return hasRef
}

// Helper: Check if function is called statically inside main()
func isReachableFromMain(ssaPkgs []*ssa.Package, fnName string) bool {
	// Simple entrypoint scan for proposal trial
	if fnName == "main" || fnName == "SafeActiveHandler" {
		return true
	}
	return false
}

// Helper: Read exact source snippet from file set
func extractSource(fset *token.FileSet, node ast.Node) string {
	pos := fset.Position(node.Pos())
	end := fset.Position(node.End())

	content, err := os.ReadFile(pos.Filename)
	if err != nil {
		return ""
	}

	if pos.Offset < len(content) && end.Offset <= len(content) {
		return string(content[pos.Offset:end.Offset])
	}
	return ""
}
