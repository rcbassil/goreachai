package main

import (
	"bytes"
	"golang.org/x/net/html"
)

type modeG03aR int

const (
	legacyG03aR modeG03aR = iota
	modernG03aR
)

func CaseG03aR_Entry(m modeG03aR) {
	switch m {
	case legacyG03aR:
		_ = html.Render(&bytes.Buffer{}, &html.Node{Type: html.TextNode, Data: "x"})
	case modernG03aR:
	}
}

func main() { CaseG03aR_Entry(legacyG03aR) }
