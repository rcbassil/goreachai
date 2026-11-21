package main

import (
	"golang.org/x/text/unicode/norm"
)

func CaseG16cR_Entry() {
	ch := make(chan int, 1)
	ch <- 1
	select {
	case <-ch:
		_ = norm.NFC.String("x")
	default:
	}
}

func main() { CaseG16cR_Entry() }
