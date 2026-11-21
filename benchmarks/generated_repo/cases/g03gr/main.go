package main

import (
	"github.com/golang-jwt/jwt/v4"
)

type modeG03gR int

const (
	legacyG03gR modeG03gR = iota
	modernG03gR
)

func CaseG03gR_Entry(m modeG03gR) {
	switch m {
	case legacyG03gR:
		_, _ = jwt.Parse("a.b.c", nil)
	case modernG03gR:
	}
}

func main() { CaseG03gR_Entry(legacyG03gR) }
