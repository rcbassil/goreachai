package main

import (
	"bytes"
	"golang.org/x/net/html"
)

var renderEnabled = true

func init() {
	renderEnabled = false
}

func CaseE28_HTMLPath() {
	if renderEnabled {
		var buf bytes.Buffer
		_ = html.Render(&buf, &html.Node{Type: html.TextNode, Data: "x"})
	}
}

func main() { CaseE28_HTMLPath() }
