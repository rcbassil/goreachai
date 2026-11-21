package main

import (
	"github.com/golang-jwt/jwt/v4"
)

var enabledG11gU bool

func init() { enabledG11gU = false }

func CaseG11gU_Entry() {
	if enabledG11gU {
		_, _ = jwt.Parse("a.b.c", nil)
	}
}

func main() { CaseG11gU_Entry() }
