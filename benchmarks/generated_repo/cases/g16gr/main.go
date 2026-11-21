package main

import (
	"github.com/golang-jwt/jwt/v4"
)

func CaseG16gR_Entry() {
	ch := make(chan int, 1)
	ch <- 1
	select {
	case <-ch:
		_, _ = jwt.Parse("a.b.c", nil)
	default:
	}
}

func main() { CaseG16gR_Entry() }
