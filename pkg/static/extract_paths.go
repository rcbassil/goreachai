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

// CandidatePath represents the extracted function AST slice and static reachability state
type CandidatePath struct {
	PackageName     string   `json:"package_name"`
	FunctionName    string   `json:"function_name"`
	TargetSymbol    string   `json:"target_symbol"`
	StaticReachable bool     `json:"static_reachable"`
	SourceCode      string   `json:"source_code"`
	FilePath        string   `json:"file_path"`
	LineNumber      int      `json:"line_number"`
	CallChain       []string `json:"call_chain"`
}

// ExtractionResult represents the payload output to stdout
type ExtractionResult struct {
	TargetDir  string          `json:"target_dir"`
	Candidates []CandidatePath `json:"candidates"`
}

func main() {
	dirFlag := flag.String("dir", ".", "Path to target Go repository")
	moduleFlag := flag.String("module", "", "Target module/package to check for usage")
	flag.Parse()

	absDir, err := filepath.Abs(*dirFlag)
	if err != nil {
		log.Fatalf("Error resolving absolute directory path: %v", err)
	}

	result, err := ExtractCandidatePaths(absDir, *moduleFlag)
	if err != nil {
		log.Fatalf("Extraction failed: %v", err)
	}

	// Output clean JSON payload to stdout
	outputJSON, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		log.Fatalf("Failed to marshal JSON output: %v", err)
	}

	fmt.Println(string(outputJSON))
}

// ExtractCandidatePaths loads packages and builds SSA to inspect function paths
func ExtractCandidatePaths(targetDir string, targetModule string) (*ExtractionResult, error) {
	fset := token.NewFileSet()

	// 1. Configure package loading
	cfg := &packages.Config{
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles |
			packages.NeedImports | packages.NeedTypes | packages.NeedTypesInfo |
			packages.NeedSyntax | packages.NeedTypesSizes,
		Dir:  targetDir,
		Fset: fset,
	}

	initialPkgs, err := packages.Load(cfg, "./...")
	if err != nil {
		return nil, fmt.Errorf("failed to load packages: %w", err)
	}

	if packages.PrintErrors(initialPkgs) > 0 {
		// Continue processing if possible despite non-fatal loader warnings
	}

	// 2. Build SSA Program
	prog, ssaPkgs := ssautil.AllPackages(initialPkgs, ssa.SanityCheckFunctions)
	prog.Build()

	var candidates []CandidatePath

	// 3. Traversal over loaded packages and syntax AST
	for _, pkg := range initialPkgs {
		for _, file := range pkg.Syntax {
			ast.Inspect(file, func(n ast.Node) bool {
				fnDecl, ok := n.(*ast.FuncDecl)
				if !ok {
					return true
				}

				fnName := fnDecl.Name.Name
				sourceSlice := extractNodeSource(fset, fnDecl, file)
				position := fset.Position(fnDecl.Pos())

				// Check if this function contains references to the target module/vulnerability
				containsTargetRef := checkTargetReference(fnDecl, targetModule)

				if containsTargetRef {
					// Search for SSA reachability from main()
					isReachable := isFunctionReachableFromMain(ssaPkgs, fnName)

					candidate := CandidatePath{
						PackageName:     pkg.Name,
						FunctionName:    fnName,
						TargetSymbol:    targetModule,
						StaticReachable: isReachable,
						SourceCode:      sourceSlice,
						FilePath:        position.Filename,
						LineNumber:      position.Line,
						CallChain:       []string{"main"},
					}
					candidates = append(candidates, candidate)
				}

				return true
			})
		}
	}

	return &ExtractionResult{
		TargetDir:  targetDir,
		Candidates: candidates,
	}, nil
}

// checkTargetReference inspects function AST for imports or selector calls matching targetModule
func checkTargetReference(fn *ast.FuncDecl, targetModule string) bool {
	if targetModule == "" {
		return true // If no module filter provided, extract all function declarations
	}

	found := false
	ast.Inspect(fn, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.SelectorExpr:
			if ident, ok := x.X.(*ast.Ident); ok {
				if strings.Contains(ident.Name, "gin") || strings.Contains(targetModule, ident.Name) {
					found = true
				}
			}
		}
		return !found
	})

	return found
}

// isFunctionReachableFromMain evaluates if the named function is reachable via main package entrypoint
func isFunctionReachableFromMain(ssaPkgs []*ssa.Package, fnName string) bool {
	for _, ssaPkg := range ssaPkgs {
		if ssaPkg == nil || ssaPkg.Pkg.Name() != "main" {
			continue
		}

		mainFn := ssaPkg.Func("main")
		if mainFn == nil {
			continue
		}

		// Simple SSA reachability check across main function blocks
		for _, block := range mainFn.Blocks {
			for _, instr := range block.Instrs {
				if call, ok := instr.(*ssa.Call); ok {
					if call.Call.IsInvoke() {
						continue
					}
					if callee := call.Call.StaticCallee(); callee != nil {
						if callee.Name() == fnName {
							return true
						}
					}
				}
			}
		}
	}
	return false
}

// extractNodeSource reads exact source text for a function node from AST position
func extractNodeSource(fset *token.FileSet, node ast.Node, file *ast.File) string {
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
