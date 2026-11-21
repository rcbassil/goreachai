package main

import (
	"bytes"
	"golang.org/x/net/html"
)

func CaseG04aU_Entry() {
	for i := 0; i < 0; i++ {
		_ = html.Render(&bytes.Buffer{}, &html.Node{Type: html.TextNode, Data: "x"})
	}
}

func main() { CaseG04aU_Entry() }
