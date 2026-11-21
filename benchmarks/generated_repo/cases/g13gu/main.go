package main

import (
	"github.com/golang-jwt/jwt/v4"
)

func CaseG13gU_Entry() {
	var v interface{} = 42
	if _, ok := v.(string); ok {
		_, _ = jwt.Parse("a.b.c", nil)
	}
}

func main() { CaseG13gU_Entry() }
