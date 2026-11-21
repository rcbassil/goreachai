package main

import (
	"bytes"
	"golang.org/x/net/html"
)

func CaseG16aR_Entry() {
	ch := make(chan int, 1)
	ch <- 1
	select {
	case <-ch:
		_ = html.Render(&bytes.Buffer{}, &html.Node{Type: html.TextNode, Data: "x"})
	default:
	}
}

func main() { CaseG16aR_Entry() }
