package main

import (
	"bytes"
	"golang.org/x/net/html"
)

var enabledG11aR bool

func init() { enabledG11aR = true }

func CaseG11aR_Entry() {
	if enabledG11aR {
		_ = html.Render(&bytes.Buffer{}, &html.Node{Type: html.TextNode, Data: "x"})
	}
}

func main() { CaseG11aR_Entry() }
