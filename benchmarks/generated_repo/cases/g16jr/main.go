package main

import (
	jose "github.com/go-jose/go-jose/v3"
)

func CaseG16jR_Entry() {
	ch := make(chan int, 1)
	ch <- 1
	select {
	case <-ch:
		_, _ = jose.ParseSigned("a.b.c")
	default:
	}
}

func main() { CaseG16jR_Entry() }
