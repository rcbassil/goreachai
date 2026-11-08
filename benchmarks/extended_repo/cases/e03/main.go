package main

import (
	"bytes"
	"golang.org/x/net/html"
)

type renderer interface{ Render() }

type htmlRenderer03 struct{}

func (htmlRenderer03) Render() {
	var buf bytes.Buffer
	_ = html.Render(&buf, &html.Node{Type: html.TextNode, Data: "x"})
}

type wrapper struct{ renderer }

func CaseE03_HTMLPath() {
	w := wrapper{htmlRenderer03{}}
	w.Render()
}

func main() { CaseE03_HTMLPath() }
