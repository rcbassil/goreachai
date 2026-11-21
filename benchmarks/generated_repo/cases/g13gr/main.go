package main

import (
	"github.com/golang-jwt/jwt/v4"
)

func CaseG13gR_Entry() {
	var v interface{} = "x"
	if _, ok := v.(string); ok {
		_, _ = jwt.Parse("a.b.c", nil)
	}
}

func main() { CaseG13gR_Entry() }
