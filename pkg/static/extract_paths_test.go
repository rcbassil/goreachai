package main

import (
	"go/constant"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/tools/go/callgraph/cha"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
)

func intConst(v int64) *ssa.Const {
	return ssa.NewConst(constant.MakeInt64(v), types.Typ[types.Int])
}

func TestEvalConstFoldsBoundParameterComparison(t *testing.T) {
	m := &ssa.Parameter{}
	cond := &ssa.BinOp{Op: token.EQL, X: m, Y: intConst(0)}

	if got := evalConst(cond, map[ssa.Value]constant.Value{m: constant.MakeInt64(1)}); got == nil || constant.BoolVal(got) {
		t.Fatalf("m=1: want constant false, got %v", got)
	}
	if got := evalConst(cond, map[ssa.Value]constant.Value{m: constant.MakeInt64(0)}); got == nil || !constant.BoolVal(got) {
		t.Fatalf("m=0: want constant true, got %v", got)
	}
}

func TestEvalConstLeavesUnknownParameterOpen(t *testing.T) {
	m := &ssa.Parameter{}
	cond := &ssa.BinOp{Op: token.EQL, X: m, Y: intConst(0)}
	if got := evalConst(cond, nil); got != nil {
		t.Fatalf("unbound parameter must stay unknown, got %v", got)
	}
}

func TestEvalConstNotAndArithmetic(t *testing.T) {
	x := &ssa.BinOp{Op: token.MUL, X: intConst(5), Y: intConst(5)}
	lt := &ssa.BinOp{Op: token.LSS, X: x, Y: intConst(0)}
	if got := evalConst(lt, nil); got == nil || constant.BoolVal(got) {
		t.Fatalf("5*5 < 0: want false, got %v", got)
	}
	not := &ssa.UnOp{Op: token.NOT, X: lt}
	if got := evalConst(not, nil); got == nil || !constant.BoolVal(got) {
		t.Fatalf("!(5*5 < 0): want true, got %v", got)
	}
}

func TestEvalConstDivisionByZeroDoesNotPanic(t *testing.T) {
	div := &ssa.BinOp{Op: token.QUO, X: intConst(1), Y: intConst(0)}
	if got := evalConst(div, nil); got != nil {
		t.Fatalf("want unknown, got %v", got)
	}
}

func TestConstBindingKeyIsOrderIndependent(t *testing.T) {
	a := constBinding{0: constant.MakeInt64(1), 2: constant.MakeString("x")}
	b := constBinding{2: constant.MakeString("x"), 0: constant.MakeInt64(1)}
	if a.key() != b.key() {
		t.Fatalf("keys differ: %q vs %q", a.key(), b.key())
	}
	if (constBinding{}).key() != "" {
		t.Fatal("empty binding must have the empty key")
	}
}

func TestFoldCallRequiresDefersAndRecoverToBeAbsent(t *testing.T) {
	// A call with no static callee (e.g. a function value) must stay unknown.
	call := &ssa.Call{Call: ssa.CallCommon{Value: &ssa.Parameter{}}}
	if got := evalConst(call, nil); got != nil {
		t.Fatalf("dynamic call must be unknown, got %v", got)
	}
}

// candidatesFor builds a throwaway module holding vuln/vuln.go and main.go, and runs the
// extractor over it the way main() does, with the target module "example.com/t/vuln".
func candidatesFor(t *testing.T, mainSrc string) []SSACandidate {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"go.mod":       "module example.com/t\n\ngo 1.21\n",
		"vuln/vuln.go": "package vuln\n\nfunc Do() {}\n",
		"main.go":      mainSrc,
	}
	for name, body := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	pkgs, err := packages.Load(&packages.Config{Mode: packages.LoadAllSyntax, Dir: dir, Fset: token.NewFileSet()}, "./...")
	if err != nil || packages.PrintErrors(pkgs) > 0 {
		t.Fatalf("loading the test module: %v", err)
	}
	prog, _ := ssautil.AllPackages(pkgs, ssa.InstantiateGenerics)
	prog.Build()
	an := newAnalysis(prog, dir, "example.com/t/vuln")
	an.run()
	return extractReachability(prog, cha.CallGraph(prog), dir, "example.com/t/vuln", an)
}

func interfaceFacts(c SSACandidate) []string {
	var out []string
	for _, f := range c.ConstantFacts {
		if strings.Contains(f, "interface call") {
			out = append(out, f)
		}
	}
	return out
}

const ifaceHeader = `package main

import (
	"os"

	"example.com/t/vuln"
)

type runner interface{ Run() }
type realImpl struct{}
type noopImpl struct{}

func (realImpl) Run() { vuln.Do() }
func (noopImpl) Run() {}

func entry(r runner) { r.Run() }
`

func TestInterfaceCallResolvesToTheOnlyConstructedImplementation(t *testing.T) {
	cands := candidatesFor(t, ifaceHeader+"func main() { entry(realImpl{}); _ = os.Args }\n")
	for _, c := range cands {
		if !strings.Contains(c.FunctionName, "realImpl") {
			continue
		}
		facts := interfaceFacts(c)
		if len(facts) != 1 || !strings.Contains(facts[0], "can only reach (realImpl).Run") || !strings.Contains(facts[0], "only implementation") {
			t.Fatalf("want one fact naming (realImpl).Run as the only implementation, got %q", facts)
		}
		return
	}
	t.Fatalf("no candidate for realImpl.Run in %+v", cands)
}

func TestInterfaceCallListsEveryConstructedImplementation(t *testing.T) {
	src := ifaceHeader + "func main() {\n\tif len(os.Args) > 1 {\n\t\tentry(noopImpl{})\n\t}\n\tentry(realImpl{})\n}\n"
	for _, c := range candidatesFor(t, src) {
		if !strings.Contains(c.FunctionName, "realImpl") {
			continue
		}
		facts := interfaceFacts(c)
		if len(facts) != 1 || !strings.Contains(facts[0], "one of these implementations") ||
			!strings.Contains(facts[0], "(noopImpl).Run") || !strings.Contains(facts[0], "(realImpl).Run") {
			t.Fatalf("want one fact listing both implementations, got %q", facts)
		}
		return
	}
	t.Fatal("no candidate for realImpl.Run")
}

func TestPlainCallGetsNoInterfaceFact(t *testing.T) {
	src := "package main\n\nimport \"example.com/t/vuln\"\n\nfunc helper() { vuln.Do() }\n\nfunc main() { helper() }\n"
	for _, c := range candidatesFor(t, src) {
		if len(interfaceFacts(c)) != 0 {
			t.Fatalf("a direct call is not an interface call, got %q", c.ConstantFacts)
		}
	}
}
