package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"go/constant"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strings"

	"golang.org/x/tools/go/callgraph"
	"golang.org/x/tools/go/callgraph/cha"
	"golang.org/x/tools/go/callgraph/rta"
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

	// CallPath lists the nearest in-repo callers, with call-site lines and constant
	// arguments. ProvenUnreachable is set when constant propagation shows the
	// vulnerable call can never execute (UnreachableReason says why).
	CallPath          []CallFrame `json:"call_path,omitempty"`
	ConstantFacts     []string    `json:"constant_facts,omitempty"`
	ProvenUnreachable bool        `json:"proven_unreachable,omitempty"`
	UnreachableReason string      `json:"unreachable_reason,omitempty"`
}

type SSAResult struct {
	TargetDir  string         `json:"target_dir"`
	Candidates []SSACandidate `json:"candidates"`

	// FailedModules maps a module whose analysis panicked to the reason. It has no candidates.
	FailedModules map[string]string `json:"failed_modules,omitempty"`
}

func main() {
	dirFlag := flag.String("dir", ".", "Path to target repository directory")
	moduleFlag := flag.String("module", "", "Target third-party module/symbol to trace (e.g., github.com/gin-gonic/gin)")
	modulesFlag := flag.String("modules", "", "Comma-separated target modules, all traced over one load of the program")
	flag.Parse()

	modules := targetModules(*moduleFlag, *modulesFlag)
	if len(modules) == 0 {
		fmt.Fprintln(os.Stderr, "Error: --module or --modules is required")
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
	prog, repoPkgs := ssautil.AllPackages(pkgs, ssa.InstantiateGenerics)
	prog.Build()

	// 3. Build Call Graph using Class Hierarchy Analysis (CHA)
	cg := cha.CallGraph(prog)

	// 4-5. Per target module: walk the program for call paths and unreachability proofs,
	// then trace reachability from main entries to the module's symbols. Everything above is
	// independent of the target, so it is done once however many modules there are.
	candidates, failed := analyzeModules(modules, func(module string) []SSACandidate {
		an := newAnalysis(prog, absDir, module)
		an.run()
		return extractReachability(prog, repoPkgs, cg, absDir, module, an)
	})

	// 6. Output JSON payload
	result := SSAResult{
		TargetDir:     absDir,
		Candidates:    candidates,
		FailedModules: failed,
	}

	outJSON, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to serialize JSON: %v\n", err)
		os.Exit(1)
	}

	fmt.Println(string(outJSON))
}

// targetModules merges --module and --modules, dropping blanks and repeats.
func targetModules(single, list string) []string {
	var modules []string
	seen := map[string]bool{}
	for _, m := range append([]string{single}, strings.Split(list, ",")...) {
		if m = strings.TrimSpace(m); m != "" && !seen[m] {
			seen[m] = true
			modules = append(modules, m)
		}
	}
	return modules
}

// analyzeModules runs analyze for each module in turn. A panic costs only the module that
// caused it: it is reported in failed and the others are still analysed.
func analyzeModules(modules []string, analyze func(string) []SSACandidate) (candidates []SSACandidate, failed map[string]string) {
	for _, module := range modules {
		func() {
			defer func() {
				if r := recover(); r != nil {
					if failed == nil {
						failed = map[string]string{}
					}
					failed[module] = fmt.Sprint(r)
					fmt.Fprintf(os.Stderr, "Analysis of %s panicked: %v\n%s", module, r, debug.Stack())
				}
			}()
			candidates = append(candidates, analyze(module)...)
		}()
	}
	return candidates, failed
}

func extractReachability(prog *ssa.Program, repoPkgs []*ssa.Package, cg *callgraph.Graph, rootDir string, targetModule string, an *analysis) []SSACandidate {
	var candidates []SSACandidate
	visited := make(map[*callgraph.Node]bool)

	// Find main functions or entry points as roots for call graph traversal
	var entryNodes []*callgraph.Node
	for _, node := range cg.Nodes {
		if node.Func != nil && node.Func.Pkg != nil && node.Func.Pkg.Pkg.Name() == "main" && node.Func.Name() == "main" {
			entryNodes = append(entryNodes, node)
			// Inits run before main(). The package's synthetic init initializes its
			// variables and calls its declared inits and the inits of its imports.
			if init := cg.Nodes[node.Func.Pkg.Func("init")]; init != nil {
				entryNodes = append(entryNodes, init)
			}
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

	// A dependency cannot import the repository, so its init cannot call back into it.
	// Following one would only let CHA link the dynamic calls inside it to every
	// function with a matching signature, including uncalled ones in the repository.
	inRepo := make(map[*ssa.Package]bool)
	for _, pkg := range repoPkgs {
		inRepo[pkg] = true
	}
	isDependencyInit := func(fn *ssa.Function) bool {
		return fn != nil && fn.Pkg != nil && !inRepo[fn.Pkg] && fn == fn.Pkg.Func("init")
	}

	// Traverse call graph using DFS to determine reachability
	var dfs func(node *callgraph.Node)
	dfs = func(node *callgraph.Node) {
		if node == nil || visited[node] {
			return
		}
		visited[node] = true

		for _, edge := range node.Out {
			if !isDependencyInit(edge.Callee.Func) {
				dfs(edge.Callee)
			}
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

			cand := SSACandidate{
				FunctionName:    fnName,
				FilePath:        relativepath(rootDir, pos.Filename),
				LineNumber:      pos.Line,
				SourceCode:      sourceSnippet,
				TargetSymbol:    targetModule,
				StaticReachable: isReachable,
			}
			if w := an.witness[node.Func]; w != nil {
				cand.CallPath = an.callPathFor(node.Func, w)
				cand.ConstantFacts = an.facts(w)
			} else if isReachable && an.enabled && an.complete {
				cand.ProvenUnreachable = true
				cand.UnreachableReason = an.proofReason(node.Func)
			}
			candidates = append(candidates, cand)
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

// ---------------------------------------------------------------------------
// Call-path context and constant propagation
//
// The CHA walk above only says "some path from main() reaches this function". It
// ignores the values on that path, so a guard like `if mode == "skip" { return }`
// in the candidate looks passable even when main() calls it with "skip". The analysis
// below walks the program from the entry points the way the runtime would, carrying
// the constant arguments each call passes and pruning `if` branches whose condition
// folds to a constant. It gives two things per candidate:
//
//   - a call path (shortest chain of callers, with call-site lines and the constant
//     argument values) that the LLM is shown as context, and
//   - a proof of unreachability when no state of the walk can reach the block that
//     holds the vulnerable call. That verdict is deterministic, so the LLM is skipped.
//
// It is deliberately conservative: an argument or condition it cannot fold as a
// constant leaves both branches open, and when the walk hits a size cap it makes no
// proof at all. Reflection and assembly are not modelled (same gap as the CHA walk).
// ---------------------------------------------------------------------------

const (
	maxCallFrames    = 3      // caller frames (nearest to the candidate) sent as context
	maxStatesPerFunc = 16     // distinct constant bindings tracked per function before widening to "unknown"
	maxTotalStates   = 200000 // hard cap on the walk; beyond it no unreachability is claimed
	maxReasonFolds   = 3
)

// CallFrame is one caller on the path from an entry point to a candidate.
type CallFrame struct {
	Function string   `json:"function"`
	FilePath string   `json:"file_path"`
	CallLine int      `json:"call_line"`
	CallSite string   `json:"call_site"`
	Args     []string `json:"args,omitempty"`
	Source   string   `json:"source_code,omitempty"`
}

// constBinding maps a parameter index to the constant a caller passes for it.
type constBinding map[int]constant.Value

func (b constBinding) key() string {
	if len(b) == 0 {
		return ""
	}
	idx := make([]int, 0, len(b))
	for i := range b {
		idx = append(idx, i)
	}
	sort.Ints(idx)
	var sb strings.Builder
	for _, i := range idx {
		fmt.Fprintf(&sb, "%d=%s;", i, b[i].ExactString())
	}
	return sb.String()
}

// state is one function visited with one set of constant arguments.
type state struct {
	fn      *ssa.Function
	binding constBinding
	parent  *state
	site    ssa.CallInstruction      // call in parent that led here
	args    []string                 // rendered arguments of that call
	cg      *callgraph.Graph         // the RTA call graph of the program this state belongs to
	reach   map[*ssa.BasicBlock]bool // nil: nothing was pruned, every block is reachable
	folds   []fold                   // each branch resolved to a constant, with a readable description
}

type targetInfo struct {
	matched bool
	blocks  map[*ssa.BasicBlock]bool // blocks holding an instruction that mentions the target
}

type analysis struct {
	prog    *ssa.Program
	rootDir string
	target  string

	cg  *callgraph.Graph   // RTA call graph of the program being walked
	cgs []*callgraph.Graph // the RTA call graph of every program walked

	enabled  bool // a main package exists, so "reachable from main" is meaningful
	complete bool // the walk finished without hitting maxTotalStates

	witness  map[*ssa.Function]*state   // first state in which the candidate's target block is reachable
	first    map[*ssa.Function]*state   // first state in which each function was visited
	pruned   map[*ssa.Function][]*state // states where at least one branch was folded
	visited  map[*ssa.Function]bool
	targets  map[*ssa.Function]*targetInfo
	bySite   map[*ssa.Function]map[ssa.CallInstruction][]*callgraph.Edge
	srcLines map[string][]string
}

func newAnalysis(prog *ssa.Program, rootDir, target string) *analysis {
	return &analysis{
		prog: prog, rootDir: rootDir, target: target,
		witness:  map[*ssa.Function]*state{},
		first:    map[*ssa.Function]*state{},
		pruned:   map[*ssa.Function][]*state{},
		visited:  map[*ssa.Function]bool{},
		targets:  map[*ssa.Function]*targetInfo{},
		bySite:   map[*ssa.Function]map[ssa.CallInstruction][]*callgraph.Edge{},
		srcLines: map[string][]string{},
	}
}

// inRoot reports whether fn is defined in a file under the scanned repository.
func (a *analysis) inRoot(fn *ssa.Function) bool {
	if fn == nil {
		return false
	}
	pos := a.prog.Fset.Position(fn.Pos())
	if !pos.IsValid() || pos.Line <= 0 {
		return false
	}
	rel := relativepath(a.rootDir, pos.Filename)
	return !(strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) && !strings.HasPrefix(pos.Filename, a.rootDir))
}

// targetOf finds where fn mentions the target module (cached).
func (a *analysis) targetOf(fn *ssa.Function) *targetInfo {
	if ti, ok := a.targets[fn]; ok {
		return ti
	}
	ti := &targetInfo{blocks: map[*ssa.BasicBlock]bool{}}
	for _, b := range fn.Blocks {
		for _, ins := range b.Instrs {
			if strings.Contains(ins.String(), a.target) {
				ti.matched = true
				ti.blocks[b] = true
				break
			}
		}
	}
	if !ti.matched {
		for _, fv := range fn.FreeVars {
			if strings.Contains(fv.Type().String(), a.target) {
				ti.matched = true
				break
			}
		}
	}
	a.targets[fn] = ti
	return ti
}

// program is one executable: a main package with every package it imports. A repository
// with several main packages (the benchmark has one per case) is several programs, and
// the code of one never runs in another.
type program struct {
	roots []*ssa.Function // main.main plus the init of every package in the program
}

// candidatePackages are the packages that hold a function mentioning the target module.
func (a *analysis) candidatePackages() map[*ssa.Package]bool {
	pkgs := map[*ssa.Package]bool{}
	for fn := range ssautil.AllFunctions(a.prog) {
		if fn.Pkg != nil && a.inRoot(fn) && a.targetOf(fn).matched {
			pkgs[fn.Pkg] = true
		}
	}
	return pkgs
}

// importClosure is pkg and everything it imports, directly or not.
func (a *analysis) importClosure(pkg *ssa.Package) []*ssa.Package {
	seen := map[*ssa.Package]bool{pkg: true}
	out := []*ssa.Package{pkg}
	for i := 0; i < len(out); i++ {
		for _, imp := range out[i].Pkg.Imports() {
			if ip := a.prog.ImportedPackage(imp.Path()); ip != nil && !seen[ip] {
				seen[ip] = true
				out = append(out, ip)
			}
		}
	}
	return out
}

// programs returns the programs worth analysing: those with a main package that contains,
// or imports, a package holding a candidate. A nil result means there is no main package at
// all, so "reachable from main" is meaningless and nothing is proven.
func (a *analysis) programs() (progs []program, haveMain bool) {
	var mains []*ssa.Package
	for _, pkg := range a.prog.AllPackages() {
		if pkg.Pkg.Name() == "main" && pkg.Func("main") != nil {
			mains = append(mains, pkg)
		}
	}
	if len(mains) == 0 {
		return nil, false
	}
	sort.Slice(mains, func(i, j int) bool { return mains[i].Pkg.Path() < mains[j].Pkg.Path() })
	cands := a.candidatePackages()
	for _, m := range mains {
		closure := a.importClosure(m)
		relevant := false
		for _, p := range closure {
			relevant = relevant || cands[p]
		}
		if !relevant {
			continue
		}
		roots := []*ssa.Function{m.Func("main")}
		for _, p := range closure {
			if f := p.Func("init"); f != nil {
				roots = append(roots, f)
			}
		}
		sort.Slice(roots, func(i, j int) bool { return roots[i].String() < roots[j].String() })
		progs = append(progs, program{roots: roots})
	}
	return progs, true
}

// run analyses every program that can reach a candidate, one after another. Within a
// program it is a breadth-first walk over (function, constant arguments) states, so the
// first state to reach a candidate also gives its shortest call path.
func (a *analysis) run() {
	progs, haveMain := a.programs()
	if !haveMain {
		return
	}
	a.enabled, a.complete = true, true
	for _, p := range progs {
		a.walk(p)
	}
}

func (a *analysis) walk(p program) {
	// CHA links every dynamic call to every function with a matching signature, which
	// drags in unrelated callees (the runtime's func(string) hook "calls" any
	// func(string) in the program) and makes proofs impossible. RTA only counts
	// functions whose address is taken and interface types that are instantiated in code
	// that is itself reachable from the roots.
	a.cg = rta.Analyze(p.roots, true).CallGraph
	a.cgs = append(a.cgs, a.cg)
	a.bySite = map[*ssa.Function]map[ssa.CallInstruction][]*callgraph.Edge{}

	var queue []*state
	seen := map[string]bool{}
	perFn := map[*ssa.Function]int{}
	push := func(fn *ssa.Function, b constBinding, parent *state, site ssa.CallInstruction, args []string) {
		if fn == nil || len(fn.Blocks) == 0 {
			return
		}
		if len(b) > 0 && perFn[fn] >= maxStatesPerFunc {
			b = nil // widen: too many distinct constants, treat the arguments as unknown
			args = nil
		}
		key := fmt.Sprintf("%p|%s", fn, b.key())
		if seen[key] {
			return
		}
		if len(seen) >= maxTotalStates {
			a.complete = false
			return
		}
		seen[key] = true
		perFn[fn]++
		queue = append(queue, &state{fn: fn, binding: b, parent: parent, site: site, args: args, cg: a.cg})
	}
	for _, r := range p.roots {
		push(r, nil, nil, nil, nil)
	}
	for i := 0; i < len(queue); i++ {
		a.expand(queue[i], push)
		queue[i] = nil // keep the parent chain alive through state.parent only
	}
}

func chainHas(s *state, fn *ssa.Function) bool {
	for ; s != nil; s = s.parent {
		if s.fn == fn {
			return true
		}
	}
	return false
}

func (a *analysis) expand(s *state, push func(*ssa.Function, constBinding, *state, ssa.CallInstruction, []string)) {
	fn := s.fn
	env := map[ssa.Value]constant.Value{}
	for i, p := range fn.Params {
		if c, ok := s.binding[i]; ok {
			env[p] = c
		}
	}
	s.reach, s.folds = a.reachableBlocks(fn, env, s.binding)
	a.visited[fn] = true
	if len(s.folds) > 0 {
		a.pruned[fn] = append(a.pruned[fn], s)
	}

	if a.first[fn] == nil {
		a.first[fn] = s
	}

	if a.witness[fn] == nil && a.inRoot(fn) {
		if ti := a.targetOf(fn); ti.matched {
			hit := len(ti.blocks) == 0 || s.reach == nil
			for b := range ti.blocks {
				if s.reach[b] {
					hit = true
				}
			}
			if hit {
				a.witness[fn] = s
			}
		}
	}

	node := a.cg.Nodes[fn]
	if node == nil {
		return
	}
	sites, ok := a.bySite[fn]
	if !ok {
		sites = map[ssa.CallInstruction][]*callgraph.Edge{}
		for _, e := range node.Out {
			if e.Site != nil {
				sites[e.Site] = append(sites[e.Site], e)
			}
		}
		a.bySite[fn] = sites
	}
	for _, blk := range fn.Blocks {
		if s.reach != nil && !s.reach[blk] {
			continue
		}
		for _, ins := range blk.Instrs {
			ci, ok := ins.(ssa.CallInstruction)
			if !ok {
				continue
			}
			for _, e := range sites[ci] {
				b, desc := bindArgs(ci.Common(), e.Callee.Func, env)
				push(e.Callee.Func, b, s, ci, desc)
			}
		}
	}
	for _, e := range node.Out {
		if e.Site == nil { // synthetic edge: follow it with no argument knowledge
			push(e.Callee.Func, nil, s, nil, nil)
		}
	}
}

// fold records one branch the analysis resolved to a constant.
type fold struct {
	text   string          // "the branch to X is never taken": for the proof reason
	always string          // "this guard always continues to X": for the prompt's facts
	taken  *ssa.BasicBlock // the successor that is always followed
}

// reachableUnder returns the blocks of fn executable under env, calling onFold for every
// `if` whose condition folds to a constant (val is that constant).
func reachableUnder(fn *ssa.Function, env map[ssa.Value]constant.Value, depth int,
	onFold func(b *ssa.BasicBlock, ifi *ssa.If, val bool)) map[*ssa.BasicBlock]bool {
	seen := map[*ssa.BasicBlock]bool{}
	if len(fn.Blocks) == 0 {
		return seen
	}
	work := []*ssa.BasicBlock{fn.Blocks[0]}
	if fn.Recover != nil {
		work = append(work, fn.Recover) // entered by a recovered panic, not by a branch
	}
	for len(work) > 0 {
		b := work[len(work)-1]
		work = work[:len(work)-1]
		if seen[b] {
			continue
		}
		seen[b] = true
		succs := b.Succs
		if n := len(b.Instrs); n > 0 {
			if ifi, ok := b.Instrs[n-1].(*ssa.If); ok && len(b.Succs) == 2 {
				if c := evalConstDepth(ifi.Cond, env, depth); c != nil && c.Kind() == constant.Bool {
					val := constant.BoolVal(c)
					if val {
						succs = b.Succs[:1]
					} else {
						succs = b.Succs[1:]
					}
					if onFold != nil {
						onFold(b, ifi, val)
					}
				}
			}
		}
		work = append(work, succs...)
	}
	return seen
}

// reachableBlocks returns the blocks executable under env. A nil map means no branch
// was folded, i.e. every block is reachable.
func (a *analysis) reachableBlocks(fn *ssa.Function, env map[ssa.Value]constant.Value, bnd constBinding) (map[*ssa.BasicBlock]bool, []fold) {
	if len(fn.Blocks) == 0 {
		return nil, nil
	}
	var folds []fold
	seen := reachableUnder(fn, env, 0, func(b *ssa.BasicBlock, ifi *ssa.If, val bool) {
		taken, notTaken := b.Succs[1], b.Succs[0]
		if val {
			taken, notTaken = b.Succs[0], b.Succs[1]
		}
		never, always := a.describeFold(fn, b, ifi, taken, notTaken, bnd)
		folds = append(folds, fold{text: never, always: always, taken: taken})
	})
	if len(folds) == 0 {
		return nil, nil
	}
	return seen, folds
}

// evalConst folds v to a constant if it depends only on constants and bound
// parameters. It returns nil when v is unknown, which keeps both branches open.
func evalConst(v ssa.Value, env map[ssa.Value]constant.Value) constant.Value {
	return evalConstDepth(v, env, 0)
}

// maxFoldDepth bounds how many calls deep a call to a constant-returning function is
// followed, which also stops recursion.
const maxFoldDepth = 3

func evalConstDepth(v ssa.Value, env map[ssa.Value]constant.Value, depth int) (out constant.Value) {
	defer func() {
		if recover() != nil {
			out = nil
		}
	}()
	switch x := v.(type) {
	case *ssa.Const:
		return basicConst(x.Value)
	case *ssa.Parameter:
		return env[x]
	case *ssa.ChangeType:
		return evalConstDepth(x.X, env, depth)
	case *ssa.UnOp:
		xv := evalConstDepth(x.X, env, depth)
		if xv == nil {
			return nil
		}
		switch x.Op {
		case token.NOT:
			if xv.Kind() == constant.Bool {
				return constant.MakeBool(!constant.BoolVal(xv))
			}
		case token.SUB, token.XOR:
			return basicConst(constant.UnaryOp(x.Op, xv, 0))
		}
	case *ssa.Call:
		return foldCall(x, env, depth)
	case *ssa.BinOp:
		xv, yv := evalConstDepth(x.X, env, depth), evalConstDepth(x.Y, env, depth)
		if xv == nil || yv == nil {
			return nil
		}
		switch x.Op {
		case token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ:
			return constant.MakeBool(constant.Compare(xv, x.Op, yv))
		case token.ADD, token.SUB, token.MUL, token.AND, token.OR, token.XOR, token.AND_NOT:
			return basicConst(constant.BinaryOp(xv, x.Op, yv))
		}
	}
	return nil
}

// foldCall folds a call to a statically known function whose result is the same constant
// on every path that can execute under the constant arguments given, e.g.
// `func isDisabled() bool { return 10 > 100 }`. Calls it cannot resolve this way, and any
// function that defers or recovers (a deferred closure can rewrite a named result), stay
// unknown.
func foldCall(call *ssa.Call, env map[ssa.Value]constant.Value, depth int) constant.Value {
	if depth >= maxFoldDepth || call.Call.IsInvoke() {
		return nil
	}
	callee := call.Call.StaticCallee()
	if callee == nil || len(callee.Blocks) == 0 || callee.Recover != nil || len(callee.Params) != len(call.Call.Args) {
		return nil
	}
	cenv := map[ssa.Value]constant.Value{}
	for i, p := range callee.Params {
		if c := evalConstDepth(call.Call.Args[i], env, depth+1); c != nil {
			cenv[p] = c
		}
	}
	for _, b := range callee.Blocks {
		for _, ins := range b.Instrs {
			if _, ok := ins.(*ssa.Defer); ok {
				return nil
			}
		}
	}
	reach := reachableUnder(callee, cenv, depth+1, nil)
	var result constant.Value
	for b := range reach {
		if len(b.Instrs) == 0 {
			continue
		}
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok {
			continue
		}
		if len(ret.Results) != 1 {
			return nil
		}
		c := evalConstDepth(ret.Results[0], cenv, depth+1)
		if c == nil || (result != nil && !constant.Compare(result, token.EQL, c)) {
			return nil
		}
		result = c
	}
	return result
}

// basicConst keeps only the kinds the folder understands.
func basicConst(v constant.Value) constant.Value {
	if v == nil {
		return nil
	}
	switch v.Kind() {
	case constant.Bool, constant.String, constant.Int, constant.Float:
		return v
	}
	return nil
}

// bindArgs maps a call's constant arguments onto the callee's parameters and renders
// every argument for the prompt. An argument/parameter count mismatch (bound-method
// wrappers and the like) yields no binding rather than a wrong one.
func bindArgs(common *ssa.CallCommon, callee *ssa.Function, env map[ssa.Value]constant.Value) (constBinding, []string) {
	offset := 0
	if common.IsInvoke() {
		offset = 1 // the receiver is callee.Params[0] but not in Args
	}
	aligned := len(common.Args)+offset == len(callee.Params)
	var b constBinding
	var desc []string
	for i, arg := range common.Args {
		name := fmt.Sprintf("arg%d", i)
		if aligned {
			name = callee.Params[i+offset].Name()
		}
		c := evalConst(arg, env)
		switch {
		case c != nil:
			if aligned {
				if b == nil {
					b = constBinding{}
				}
				b[i+offset] = c
			}
			desc = append(desc, fmt.Sprintf("%s = %s (%s)", name, c.ExactString(), typeName(arg.Type())))
		case isNilConst(arg):
			desc = append(desc, fmt.Sprintf("%s = nil", name))
		default:
			desc = append(desc, fmt.Sprintf("%s = <not a constant>", name))
		}
	}
	return b, desc
}

func isNilConst(v ssa.Value) bool {
	c, ok := v.(*ssa.Const)
	return ok && c.IsNil()
}

func typeName(t types.Type) string {
	return types.TypeString(t, func(p *types.Package) string { return p.Name() })
}

func (a *analysis) srcLine(pos token.Position) string {
	lines, ok := a.srcLines[pos.Filename]
	if !ok {
		if data, err := os.ReadFile(pos.Filename); err == nil {
			lines = strings.Split(string(data), "\n")
		}
		a.srcLines[pos.Filename] = lines
	}
	if pos.Line < 1 || pos.Line > len(lines) {
		return ""
	}
	return strings.TrimSpace(lines[pos.Line-1])
}

func describeBinding(fn *ssa.Function, b constBinding) string {
	var parts []string
	for i, p := range fn.Params {
		if c, ok := b[i]; ok {
			parts = append(parts, fmt.Sprintf("%s = %s", p.Name(), c.ExactString()))
		}
	}
	if len(parts) == 0 {
		return "a constant condition"
	}
	return "the arguments are " + strings.Join(parts, ", ")
}

// firstPos is the position of the first statement in b (following a straight-line chain
// of blocks when b itself has none), or NoPos.
func firstPos(b *ssa.BasicBlock) token.Pos {
	for depth := 0; b != nil && depth < 4; depth++ {
		for _, ins := range b.Instrs {
			if pos := ins.Pos(); pos.IsValid() {
				return pos
			}
		}
		if len(b.Succs) != 1 {
			return token.NoPos
		}
		b = b.Succs[0]
	}
	return token.NoPos
}

// place renders "file:line `source`" for pos.
func (a *analysis) place(pos token.Pos) string {
	if !pos.IsValid() {
		return ""
	}
	p := a.prog.Fset.Position(pos)
	return fmt.Sprintf("%s:%d `%s`", relativepath(a.rootDir, p.Filename), p.Line, a.srcLine(p))
}

// describeFold words a folded branch without claiming a truth value for the source
// condition: SSA swaps the successors of `if !x`, so "the condition is false" would be
// the wrong way round for a negated guard. It names the two sides by the code they lead
// to instead. never is for a proof ("the branch to X is never taken"), always for a fact
// handed to the LLM ("this guard always continues to X").
func (a *analysis) describeFold(fn *ssa.Function, b *ssa.BasicBlock, ifi *ssa.If, taken, notTaken *ssa.BasicBlock, bnd constBinding) (never, always string) {
	pos := token.NoPos
	if ins, ok := ifi.Cond.(ssa.Instruction); ok {
		pos = ins.Pos()
	}
	for i := len(b.Instrs) - 1; i >= 0 && !pos.IsValid(); i-- {
		pos = b.Instrs[i].Pos()
	}
	at := a.place(pos)
	if at == "" {
		at = "in " + fn.Name()
	}
	why := describeBinding(fn, bnd)
	if to := a.place(firstPos(notTaken)); to != "" {
		never = fmt.Sprintf("%s: the branch to %s is never taken because %s", at, to, why)
	} else {
		never = fmt.Sprintf("%s: one branch is never taken because %s", at, why)
	}
	if to := a.place(firstPos(taken)); to != "" {
		always = fmt.Sprintf("%s: always continues to %s (the other branch is never taken) because %s", at, to, why)
	} else {
		always = fmt.Sprintf("%s: always takes the same branch, toward the vulnerable call, because %s", at, why)
	}
	return never, always
}

// callPathFor is callPath with a fix for closures. RTA lets any call through a function
// value reach every address-taken function of the same signature, so the shortest chain
// to a closure is often an unrelated `table[i]()` somewhere else in the repo. When the
// chain does not pass through the function that creates the closure, show the chain to
// that function instead, ending with the line that creates the closure. Only the display
// changes: a closure can escape its parent, so the unreachability proof never requires it.
func (a *analysis) callPathFor(fn *ssa.Function, w *state) []CallFrame {
	parent := fn.Parent()
	if parent == nil || chainHas(w, parent) || !a.inRoot(parent) {
		return a.callPath(w)
	}
	ps := a.first[parent]
	if ps == nil {
		return a.callPath(w)
	}
	frames := a.callPath(ps)
	defPos := a.prog.Fset.Position(fn.Pos())
	parentPos := a.prog.Fset.Position(parent.Pos())
	name := parent.String()
	if parent.Pkg != nil {
		name = parent.RelString(parent.Pkg.Pkg)
	}
	frames = append(frames, CallFrame{
		Function: name,
		FilePath: relativepath(a.rootDir, parentPos.Filename),
		CallLine: defPos.Line,
		CallSite: a.srcLine(defPos),
		Source:   readSourceLine(parentPos.Filename, parentPos.Line),
	})
	if len(frames) > maxCallFrames {
		frames = frames[len(frames)-maxCallFrames:]
	}
	return frames
}

// callPath renders the nearest in-repo callers on the witness chain, oldest first.
func (a *analysis) callPath(w *state) []CallFrame {
	var chain []*state
	for s := w; s != nil; s = s.parent {
		chain = append(chain, s)
	}
	// chain is candidate -> ... -> entry; frame i is chain[i+1] calling chain[i].
	var frames []CallFrame
	for i := 0; i+1 < len(chain); i++ {
		child, caller := chain[i], chain[i+1]
		if child.site == nil || !a.inRoot(caller.fn) {
			continue
		}
		callPos := a.prog.Fset.Position(child.site.Pos())
		fnPos := a.prog.Fset.Position(caller.fn.Pos())
		name := caller.fn.String()
		if caller.fn.Pkg != nil {
			name = caller.fn.RelString(caller.fn.Pkg.Pkg)
		}
		frames = append([]CallFrame{{
			Function: name,
			FilePath: relativepath(a.rootDir, fnPos.Filename),
			CallLine: callPos.Line,
			CallSite: a.srcLine(callPos),
			Args:     child.args,
			Source:   readSourceLine(fnPos.Filename, fnPos.Line),
		}}, frames...)
		if len(frames) == maxCallFrames {
			break
		}
	}
	return frames
}

const maxFacts = 4

// cfgReaches reports whether any block in targets is reachable from `from` by following
// successors (ignoring constants).
func cfgReaches(from *ssa.BasicBlock, targets map[*ssa.BasicBlock]bool) bool {
	seen := map[*ssa.BasicBlock]bool{}
	work := []*ssa.BasicBlock{from}
	for len(work) > 0 {
		b := work[len(work)-1]
		work = work[:len(work)-1]
		if seen[b] {
			continue
		}
		seen[b] = true
		if targets[b] {
			return true
		}
		work = append(work, b.Succs...)
	}
	return false
}

// facts lists the constant-resolved branches that stand between the entry point and the
// vulnerable call on the witness path: in the candidate itself (a guard the call sits
// behind) and in each caller (a guard around the call to the next frame). They are exact
// statements about the code, given to the LLM so it does not have to re-derive them (and
// get a negated helper or a satisfied guard backwards).
func (a *analysis) facts(w *state) []string {
	var out []string
	seen := map[string]bool{}
	add := func(s *state, targets map[*ssa.BasicBlock]bool) {
		for _, f := range s.folds {
			if f.taken != nil && len(targets) > 0 && cfgReaches(f.taken, targets) && !seen[f.always] {
				seen[f.always] = true
				out = append(out, f.always+"; so this guard does not block the path to the vulnerable call")
			}
		}
	}
	if ti := a.targetOf(w.fn); ti.matched {
		add(w, ti.blocks)
	}
	for c := w; c.parent != nil; c = c.parent {
		if c.site != nil && a.inRoot(c.parent.fn) {
			add(c.parent, map[*ssa.BasicBlock]bool{c.site.Block(): true})
		}
	}
	for c := w; c.parent != nil; c = c.parent {
		if f := a.interfaceFact(c); f != "" && !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	if len(out) > maxFacts {
		out = out[:maxFacts]
	}
	return out
}

// maxImplementations is the most implementations an interface call may resolve to for the
// resolution to be worth stating. A call through io.Writer resolves to dozens, and listing
// them tells the model nothing.
const maxImplementations = 3

// interfaceFact resolves the interface method call that led into state c, if it was one.
// RTA only lets an interface call reach the implementations whose type is constructed by
// code reachable from the roots, so when the program builds one implementation and merely
// declares another (a no-op next to the real one), the call can only go to the one that is
// built. Stating that removes a guess the model otherwise makes from the types declared
// nearby. It returns "" for a call that is not an interface call, is not in the repository
// or resolves to more than maxImplementations methods.
func (a *analysis) interfaceFact(c *state) string {
	if c.site == nil || c.parent == nil || c.cg == nil || !c.site.Common().IsInvoke() || !a.inRoot(c.parent.fn) {
		return ""
	}
	node := c.cg.Nodes[c.parent.fn]
	if node == nil {
		return ""
	}
	seen := map[*ssa.Function]bool{}
	var names []string
	for _, e := range node.Out {
		if e.Site != c.site || seen[e.Callee.Func] {
			continue
		}
		seen[e.Callee.Func] = true
		fn := e.Callee.Func
		if fn.Synthetic != "" {
			continue // the (*T).M wrapper SSA makes for a value method is the same implementation as (T).M
		}
		if fn.Pkg != nil {
			names = append(names, fn.RelString(fn.Pkg.Pkg))
		} else {
			names = append(names, fn.String())
		}
	}
	if len(names) == 0 || len(names) > maxImplementations || !seen[c.fn] {
		return ""
	}
	sort.Strings(names)
	common := c.site.Common()
	call := fmt.Sprintf("the interface call to %s on a %s value (line %d)",
		common.Method.Name(), typeName(common.Value.Type()), a.prog.Fset.Position(c.site.Pos()).Line)
	if len(names) == 1 {
		return fmt.Sprintf("%s can only reach %s: it is the only implementation of %s that code reachable from main constructs, so the call always goes there",
			call, names[0], typeName(common.Value.Type()))
	}
	return fmt.Sprintf("%s can only reach one of these implementations, the ones that code reachable from main constructs: %s",
		call, strings.Join(names, ", "))
}

// nodeOf finds fn in the call graph of whichever program contains it.
func (a *analysis) nodeOf(fn *ssa.Function) *callgraph.Node {
	for _, cg := range a.cgs {
		if n := cg.Nodes[fn]; n != nil {
			return n
		}
	}
	return nil
}

// proofReason explains why no state reaches the candidate's vulnerable call.
func (a *analysis) proofReason(fn *ssa.Function) string {
	var folds []string
	for _, s := range a.pruned[fn] {
		for _, f := range s.folds {
			folds = append(folds, f.text)
		}
	}
	lead := "The function is called, but constant arguments make a guard always take the same branch, so the vulnerable call never executes: "
	if len(folds) == 0 {
		if node := a.nodeOf(fn); node != nil {
			for _, e := range node.In {
				if e.Site == nil || e.Caller.Func == nil {
					continue
				}
				caller := e.Caller.Func
				if !a.visited[caller] {
					continue // an unreachable caller says nothing about the guard
				}
				for _, s := range a.pruned[caller] {
					if s.reach != nil && !s.reach[e.Site.Block()] {
						for _, f := range s.folds {
							folds = append(folds, f.text)
						}
						break
					}
				}
			}
		}
		lead = "Every call to the function sits behind a branch that constant propagation resolves to never taken, so it is never invoked: "
	}
	if len(folds) == 0 {
		return "Constant propagation from the program entry points finds no executable path to the vulnerable call."
	}
	if len(folds) > maxReasonFolds {
		folds = folds[:maxReasonFolds]
	}
	return lead + strings.Join(folds, "; ") + "."
}
