package main

import (
	"golang.org/x/net/idna"
)

func CaseG16kR_Entry() {
	ch := make(chan int, 1)
	ch <- 1
	select {
	case <-ch:
		_, _ = idna.ToASCII("example.com")
	default:
	}
}

func main() { CaseG16kR_Entry() }
