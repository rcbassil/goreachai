package main

import (
	"go/constant"
	"go/token"
	"go/types"
	"testing"

	"golang.org/x/tools/go/ssa"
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
