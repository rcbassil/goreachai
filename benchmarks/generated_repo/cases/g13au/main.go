package main

import (
	"bytes"
	"golang.org/x/net/html"
)

func CaseG13aU_Entry() {
	var v interface{} = 42
	if _, ok := v.(string); ok {
		_ = html.Render(&bytes.Buffer{}, &html.Node{Type: html.TextNode, Data: "x"})
	}
}

func main() { CaseG13aU_Entry() }
