package main

import (
	"bytes"
	"golang.org/x/net/html"
)

const earlyG08aU = true

func CaseG08aU_Entry() {
	if earlyG08aU {
		return
	}
	defer func() {
		_ = recover()
		_ = html.Render(&bytes.Buffer{}, &html.Node{Type: html.TextNode, Data: "x"})
	}()
	panic("stop")
}

func main() { CaseG08aU_Entry() }
