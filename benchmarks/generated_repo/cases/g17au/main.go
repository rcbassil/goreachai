package main

import (
	"bytes"
	"golang.org/x/net/html"
)

type callerG17aU interface{ Call() }

type yesG17aU struct{}

func (yesG17aU) Call() {
	_ = html.Render(&bytes.Buffer{}, &html.Node{Type: html.TextNode, Data: "x"})
}

type noG17aU struct{}

func (noG17aU) Call() {}

func runG17aU[T callerG17aU](t T) { t.Call() }

func CaseG17aU_Entry() { runG17aU(noG17aU{}) }

func main() { CaseG17aU_Entry() }
