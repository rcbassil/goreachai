package main

import (
	"bytes"
	"golang.org/x/net/html"
)

var enabledG11aU bool

func init() { enabledG11aU = false }

func CaseG11aU_Entry() {
	if enabledG11aU {
		_ = html.Render(&bytes.Buffer{}, &html.Node{Type: html.TextNode, Data: "x"})
	}
}

func main() { CaseG11aU_Entry() }
