package main

import (
	"bytes"
	"golang.org/x/net/html"
)

func isDisabled() bool { return 10 > 100 }

func CaseE18_HTMLPath() {
	if !isDisabled() {
		var buf bytes.Buffer
		_ = html.Render(&buf, &html.Node{Type: html.TextNode, Data: "x"})
	}
}

func main() { CaseE18_HTMLPath() }
