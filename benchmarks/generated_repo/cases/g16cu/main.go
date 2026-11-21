package main

import (
	"golang.org/x/text/unicode/norm"
)

func CaseG16cU_Entry() {
	ch := make(chan int)
	select {
	case <-ch:
		_ = norm.NFC.String("x")
	default:
	}
}

func main() { CaseG16cU_Entry() }
