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
//	FN9-FN12 (do execute): a func-typed struct field, a goroutine, a sync.Map-stored func,
//	a closure sent over a channel.
package main

import (
	"bytes"
	"fmt"
	"io"
	"sync"

	"golang.org/x/crypto/ssh"
	"golang.org/x/net/html"
	"golang.org/x/text/unicode/norm"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

// ------------------------------------------------------------------ reachable

// FN9: html.Render, called through a func-typed field of a struct.
type renderer struct {
	render func(w io.Writer, n *html.Node) error
}

func CaseFN9_HTMLRenderViaStructField() {
	r := renderer{render: html.Render}
	var buf bytes.Buffer
	_ = r.render(&buf, &html.Node{Type: html.TextNode, Data: "reachable"})
}

// FN10: ssh.Dial, run on a goroutine and waited on. Dials a closed loopback port so it
// is refused immediately.
func CaseFN10_SSHDialInGoroutine() {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		config := &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()}
		_, _ = ssh.Dial("tcp", "127.0.0.1:1", config)
	}()
	wg.Wait()
}

// FN11: norm.NFC.String, stored in a sync.Map as an untyped value and recovered with a
// type assertion.
var normalizers sync.Map

func CaseFN11_NormViaSyncMap() {
	normalizers.Store("nfc", func(s string) string { return norm.NFC.String(s) })
	if v, ok := normalizers.Load("nfc"); ok {
		_ = v.(func(string) string)("reachable")
	}
}

// FN12: protojson.Unmarshal, in a closure sent over a channel and called by the receiver.
func CaseFN12_ProtoJSONViaChannel() {
	work := make(chan func(), 1)
	work <- func() {
		msg := &structpb.Struct{}
		_ = protojson.Unmarshal([]byte(`{}`), msg)
	}
	(<-work)()
}

func main() {
	fmt.Println("Running Held-Out Reachable Cases...")

	CaseFN9_HTMLRenderViaStructField()
	CaseFN10_SSHDialInGoroutine()
	CaseFN11_NormViaSyncMap()
	CaseFN12_ProtoJSONViaChannel()
}
