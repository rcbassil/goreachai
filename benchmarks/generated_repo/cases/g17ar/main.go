package main

import (
	"bytes"
	"golang.org/x/net/html"
)

type callerG17aR interface{ Call() }

type yesG17aR struct{}

func (yesG17aR) Call() {
	_ = html.Render(&bytes.Buffer{}, &html.Node{Type: html.TextNode, Data: "x"})
}

type noG17aR struct{}

func (noG17aR) Call() {}

func runG17aR[T callerG17aR](t T) { t.Call() }

func CaseG17aR_Entry() { runG17aR(yesG17aR{}) }

func main() { CaseG17aR_Entry() }
