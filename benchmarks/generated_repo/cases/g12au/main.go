package main

import (
	"bytes"
	"golang.org/x/net/html"
)

func limitG12aU() int { return 5 }

func CaseG12aU_Entry() {
	if limitG12aU() > 10 {
		_ = html.Render(&bytes.Buffer{}, &html.Node{Type: html.TextNode, Data: "x"})
	}
}

func main() { CaseG12aU_Entry() }
