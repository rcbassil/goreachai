package main

import (
	"bytes"
	"golang.org/x/net/html"
	"time"
)

func CaseE09_HTMLPath() {
	if time.Now().Year() < 2000 {
		var buf bytes.Buffer
		_ = html.Render(&buf, &html.Node{Type: html.TextNode, Data: "x"})
	}
}

func main() { CaseE09_HTMLPath() }
