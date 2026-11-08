package main

import (
	"bytes"
	"golang.org/x/net/html"
)

type node08 struct{}

func (n *node08) Render() {
	var buf bytes.Buffer
	_ = html.Render(&buf, &html.Node{Type: html.TextNode, Data: "x"})
}

func CaseE08_HTMLPath() {
	n := &node08{}
	g := n.Render
	g()
}

func main() { CaseE08_HTMLPath() }
