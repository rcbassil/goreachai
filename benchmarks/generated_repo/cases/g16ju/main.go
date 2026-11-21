package main

import (
	jose "github.com/go-jose/go-jose/v3"
)

func CaseG16jU_Entry() {
	ch := make(chan int)
	select {
	case <-ch:
		_, _ = jose.ParseSigned("a.b.c")
	default:
	}
}

func main() { CaseG16jU_Entry() }
