package main

import (
	"bytes"
	"golang.org/x/net/html"
)

func CaseG13aR_Entry() {
	var v interface{} = "x"
	if _, ok := v.(string); ok {
		_ = html.Render(&bytes.Buffer{}, &html.Node{Type: html.TextNode, Data: "x"})
	}
}

func main() { CaseG13aR_Entry() }
