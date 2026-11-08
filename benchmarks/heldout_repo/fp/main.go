// Held-out benchmark target, part of benchmarks/heldout_repo. The LLM prompts in
// pkg/llm/prompts were tuned against benchmarks/trial_run_repo (FP9-FP12 / FN5-FN8);
// this target was written afterwards and the prompts have never been refined with it in
// view. It uses the same four real, tracked vulnerable symbols
// but different mechanisms.
//
// The unreachable (fp) and reachable (fn) halves are separate packages on purpose:
// govulncheck reports ONE call stack per vulnerable symbol, so if both callers of a symbol
// shared a program, which case govulncheck is "credited" with would be arbitrary.
// scripts/benchmark.py runs govulncheck on each package separately.
//
//	FP13-FP16 (never execute): short-circuit &&, an unset env var, a loop over an empty
//	slice, a switch default that is never selected.
package main

import (
	"bytes"
	"fmt"
	"os"

	"golang.org/x/crypto/ssh"
	"golang.org/x/net/html"
	"golang.org/x/text/unicode/norm"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

func alwaysFalse() bool { return 10 > 100 }

// ---------------------------------------------------------------- unreachable

// FP13: golang.org/x/net/html.Render (GO-2023-1988). alwaysFalse() is false, so the
// right-hand side of && (the Render call) is never evaluated.
func CaseFP13_HTMLRenderShortCircuit() {
	var buf bytes.Buffer
	node := &html.Node{Type: html.TextNode, Data: "unreachable"}
	if alwaysFalse() && html.Render(&buf, node) == nil {
		fmt.Println("FP13 render ok")
	}
}

// FP14: golang.org/x/crypto/ssh.Dial (GO-2026-6355). The variable is not set in a
// normal run, so the dial never happens.
func CaseFP14_SSHDialEnvGuard() {
	if os.Getenv("HELDOUT_SSH_DIAL_ENABLED_FOR_TESTS_ONLY") == "1" {
		config := &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()}
		_, _ = ssh.Dial("tcp", "127.0.0.1:1", config)
	}
}

// FP15: golang.org/x/text/unicode/norm.NFC.String (GO-2026-5970). pendingInputs is
// always empty, so the loop body is never entered.
func pendingInputs() []string { return nil }

func CaseFP15_NormEmptyLoop() {
	for _, in := range pendingInputs() {
		_ = norm.NFC.String(in)
	}
}

// FP16: google.golang.org/protobuf/encoding/protojson.Unmarshal (GO-2024-2611). main()
// always passes "safe", so the default branch is never taken.
func CaseFP16_ProtoJSONSwitchDefault(mode string) {
	switch mode {
	case "safe":
		return
	default:
		msg := &structpb.Struct{}
		_ = protojson.Unmarshal([]byte(`{}`), msg)
	}
}

func main() {
	fmt.Println("Running Held-Out Unreachable Cases...")

	CaseFP13_HTMLRenderShortCircuit()
	CaseFP14_SSHDialEnvGuard()
	CaseFP15_NormEmptyLoop()
	CaseFP16_ProtoJSONSwitchDefault("safe") // always "safe", never reaches default
}
