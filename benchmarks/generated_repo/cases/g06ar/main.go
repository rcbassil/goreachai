package main

import (
	"bytes"
	"golang.org/x/net/html"
)

func CaseG06aR_Entry() {
	handlers := map[string]func(){
		"a": func() {
			_ = html.Render(&bytes.Buffer{}, &html.Node{Type: html.TextNode, Data: "x"})
		},
		"b": func() {},
	}
	handlers["a"]()
}

func main() { CaseG06aR_Entry() }
