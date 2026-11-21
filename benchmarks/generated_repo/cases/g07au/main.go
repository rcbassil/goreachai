package main

import (
	"bytes"
	"golang.org/x/net/html"
)

type runnerG07aU interface{ Run() }

type realG07aU struct{}

func (realG07aU) Run() {
	_ = html.Render(&bytes.Buffer{}, &html.Node{Type: html.TextNode, Data: "x"})
}

type noopG07aU struct{}

func (noopG07aU) Run() {}

func CaseG07aU_Entry(r runnerG07aU) { r.Run() }

func main() { CaseG07aU_Entry(noopG07aU{}) }
