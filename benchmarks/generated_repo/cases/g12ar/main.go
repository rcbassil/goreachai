package main

import (
	"bytes"
	"golang.org/x/net/html"
)

func limitG12aR() int { return 20 }

func CaseG12aR_Entry() {
	if limitG12aR() > 10 {
		_ = html.Render(&bytes.Buffer{}, &html.Node{Type: html.TextNode, Data: "x"})
	}
}

func main() { CaseG12aR_Entry() }
