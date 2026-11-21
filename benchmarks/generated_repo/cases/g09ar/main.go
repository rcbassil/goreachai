package main

import (
	"bytes"
	"golang.org/x/net/html"
)

func CaseG09aR_Entry() {
	f := func() {
		_ = html.Render(&bytes.Buffer{}, &html.Node{Type: html.TextNode, Data: "x"})
	}
	// f is called as it was defined
	f()
}

func main() { CaseG09aR_Entry() }
