package main

import (
	"bytes"
	"golang.org/x/net/html"
)

func CaseG16aU_Entry() {
	ch := make(chan int)
	select {
	case <-ch:
		_ = html.Render(&bytes.Buffer{}, &html.Node{Type: html.TextNode, Data: "x"})
	default:
	}
}

func main() { CaseG16aU_Entry() }
