package main

import (
	"bytes"
	"golang.org/x/net/html"
)

func CaseG09aU_Entry() {
	f := func() {
		_ = html.Render(&bytes.Buffer{}, &html.Node{Type: html.TextNode, Data: "x"})
	}
	f = func() {}
	f()
}

func main() { CaseG09aU_Entry() }
