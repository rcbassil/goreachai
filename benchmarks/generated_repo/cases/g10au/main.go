package main

import (
	"bytes"
	"golang.org/x/net/html"
)

func CaseG10aU_Entry() {
	table := []func(){
		func() {},
		func() {
			_ = html.Render(&bytes.Buffer{}, &html.Node{Type: html.TextNode, Data: "x"})
		},
	}
	table[0]()
}

func main() { CaseG10aU_Entry() }
