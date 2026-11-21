package main

import (
	"bytes"
	"golang.org/x/net/html"
)

const enabledG01aR = true

func CaseG01aR_Entry() {
	if enabledG01aR {
		_ = html.Render(&bytes.Buffer{}, &html.Node{Type: html.TextNode, Data: "x"})
	}
}

func main() { CaseG01aR_Entry() }
