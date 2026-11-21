package main

import (
	"bytes"
	"golang.org/x/net/html"
)

func CaseG05aU_Entry() {
	x := 5
	if x*x < 0 {
		_ = html.Render(&bytes.Buffer{}, &html.Node{Type: html.TextNode, Data: "x"})
	}
}

func main() { CaseG05aU_Entry() }
