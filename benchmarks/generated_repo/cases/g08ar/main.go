package main

import (
	"bytes"
	"golang.org/x/net/html"
)

const earlyG08aR = false

func CaseG08aR_Entry() {
	if earlyG08aR {
		return
	}
	defer func() {
		_ = recover()
		_ = html.Render(&bytes.Buffer{}, &html.Node{Type: html.TextNode, Data: "x"})
	}()
	panic("stop")
}

func main() { CaseG08aR_Entry() }
