package main

import (
	"github.com/golang-jwt/jwt/v4"
)

func CaseG16gU_Entry() {
	ch := make(chan int)
	select {
	case <-ch:
		_, _ = jwt.Parse("a.b.c", nil)
	default:
	}
}

func main() { CaseG16gU_Entry() }
