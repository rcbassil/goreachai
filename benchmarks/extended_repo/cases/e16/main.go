package main

import (
	"bytes"
	"golang.org/x/net/html"
)

type page16 struct{}

func (p *page16) Render() {
	var buf bytes.Buffer
	_ = html.Render(&buf, &html.Node{Type: html.TextNode, Data: "x"})
}

func CaseE16_HTMLPath() {
	g := (*page16).Render
	g(&page16{})
}

func main() { CaseE16_HTMLPath() }
