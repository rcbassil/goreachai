package main

import (
	"github.com/golang-jwt/jwt/v4"
)

var enabledG11gR bool

func init() { enabledG11gR = true }

func CaseG11gR_Entry() {
	if enabledG11gR {
		_, _ = jwt.Parse("a.b.c", nil)
	}
}

func main() { CaseG11gR_Entry() }
