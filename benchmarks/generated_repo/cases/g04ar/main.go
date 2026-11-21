package main

import (
	"bytes"
	"golang.org/x/net/html"
)

func CaseG04aR_Entry() {
	for i := 0; i < 1; i++ {
		_ = html.Render(&bytes.Buffer{}, &html.Node{Type: html.TextNode, Data: "x"})
	}
}

func main() { CaseG04aR_Entry() }
