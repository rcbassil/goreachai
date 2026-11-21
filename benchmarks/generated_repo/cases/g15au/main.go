package main

import (
	"bytes"
	"golang.org/x/net/html"
	"os"
)

func CaseG15aU_Entry() {
	if os.Getenv("GOREACHAI_BENCH_G15aU") != "" {
		_ = html.Render(&bytes.Buffer{}, &html.Node{Type: html.TextNode, Data: "x"})
	}
}

func main() { CaseG15aU_Entry() }
