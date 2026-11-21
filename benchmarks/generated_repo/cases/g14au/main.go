package main

import (
	"bytes"
	"golang.org/x/net/html"
	"os"
)

func CaseG14aU_Entry() {
	if len(os.Args) > 5 {
		_ = html.Render(&bytes.Buffer{}, &html.Node{Type: html.TextNode, Data: "x"})
	}
}

func main() { CaseG14aU_Entry() }
