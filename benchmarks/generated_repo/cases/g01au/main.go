package main

import (
	"bytes"
	"golang.org/x/net/html"
)

const enabledG01aU = false

func CaseG01aU_Entry() {
	if enabledG01aU {
		_ = html.Render(&bytes.Buffer{}, &html.Node{Type: html.TextNode, Data: "x"})
	}
}

func main() { CaseG01aU_Entry() }
