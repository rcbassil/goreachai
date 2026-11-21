package main

import (
	"github.com/golang-jwt/jwt/v4"
)

func CaseG10gU_Entry() {
	table := []func(){
		func() {},
		func() {
			_, _ = jwt.Parse("a.b.c", nil)
		},
	}
	table[0]()
}

func main() { CaseG10gU_Entry() }
