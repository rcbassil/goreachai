package main

import (
	"bytes"
	"golang.org/x/net/html"
)

type modeG03aU int

const (
	legacyG03aU modeG03aU = iota
	modernG03aU
)

func CaseG03aU_Entry(m modeG03aU) {
	switch m {
	case legacyG03aU:
		_ = html.Render(&bytes.Buffer{}, &html.Node{Type: html.TextNode, Data: "x"})
	case modernG03aU:
	}
}

func main() { CaseG03aU_Entry(modernG03aU) }
