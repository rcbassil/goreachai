package main

import (
	"bytes"
	"golang.org/x/net/html"
)

func CaseG06aU_Entry() {
	handlers := map[string]func(){
		"a": func() {
			_ = html.Render(&bytes.Buffer{}, &html.Node{Type: html.TextNode, Data: "x"})
		},
		"b": func() {},
	}
	handlers["b"]()
}

func main() { CaseG06aU_Entry() }
