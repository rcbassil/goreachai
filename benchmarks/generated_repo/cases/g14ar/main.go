package main

import (
	"bytes"
	"golang.org/x/net/html"
	"os"
)

func CaseG14aR_Entry() {
	if len(os.Args) > 0 {
		_ = html.Render(&bytes.Buffer{}, &html.Node{Type: html.TextNode, Data: "x"})
	}
}

func main() { CaseG14aR_Entry() }
