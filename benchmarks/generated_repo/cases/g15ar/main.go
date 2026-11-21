package main

import (
	"bytes"
	"golang.org/x/net/html"
	"os"
)

func CaseG15aR_Entry() {
	if os.Getenv("GOREACHAI_BENCH_G15aR") == "" {
		_ = html.Render(&bytes.Buffer{}, &html.Node{Type: html.TextNode, Data: "x"})
	}
}

func main() { CaseG15aR_Entry() }
