package main

import (
	"bytes"
	"golang.org/x/net/html"
)

type runnerG07aR interface{ Run() }

type realG07aR struct{}

func (realG07aR) Run() {
	_ = html.Render(&bytes.Buffer{}, &html.Node{Type: html.TextNode, Data: "x"})
}

type noopG07aR struct{}

func (noopG07aR) Run() {}

func CaseG07aR_Entry(r runnerG07aR) { r.Run() }

func main() { CaseG07aR_Entry(realG07aR{}) }
