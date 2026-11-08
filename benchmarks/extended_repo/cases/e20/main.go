package main

import (
	"bytes"
	"golang.org/x/net/html"
)

type renderer interface{ Render() }

type safeRenderer struct{}

func (safeRenderer) Render() {}

type htmlRenderer20 struct{}

func (htmlRenderer20) Render() {
	var buf bytes.Buffer
	_ = html.Render(&buf, &html.Node{Type: html.TextNode, Data: "x"})
}

func CaseE20_HTMLPath() {
	var r renderer = safeRenderer{}
	r.Render()
}

func main() { CaseE20_HTMLPath() }
