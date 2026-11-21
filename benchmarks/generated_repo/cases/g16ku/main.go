package main

import (
	"golang.org/x/net/idna"
)

func CaseG16kU_Entry() {
	ch := make(chan int)
	select {
	case <-ch:
		_, _ = idna.ToASCII("example.com")
	default:
	}
}

func main() { CaseG16kU_Entry() }
