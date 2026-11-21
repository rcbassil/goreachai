package main

import (
	"bytes"
	"golang.org/x/net/html"
)

func CaseG02aU_Entry(mode string) {
	if mode == "skip" {
		return
	}
	_ = html.Render(&bytes.Buffer{}, &html.Node{Type: html.TextNode, Data: "x"})
}

func main() { CaseG02aU_Entry("skip") }
