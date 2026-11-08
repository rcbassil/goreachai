package main

import (
	"bytes"
	"golang.org/x/net/html"
	"strconv"
)

func CaseE01_HTMLPath() {
	_, err := strconv.Atoi("42")
	if err != nil {
		var buf bytes.Buffer
		_ = html.Render(&buf, &html.Node{Type: html.TextNode, Data: "x"})
	}
}

func main() { CaseE01_HTMLPath() }
