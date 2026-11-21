package main

import (
	"github.com/golang-jwt/jwt/v4"
)

func CaseG10gR_Entry() {
	table := []func(){
		func() {},
		func() {
			_, _ = jwt.Parse("a.b.c", nil)
		},
	}
	table[1]()
}

func main() { CaseG10gR_Entry() }
