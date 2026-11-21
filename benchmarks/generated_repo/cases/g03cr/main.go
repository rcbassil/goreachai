package main

import (
	"golang.org/x/text/unicode/norm"
)

type modeG03cR int

const (
	legacyG03cR modeG03cR = iota
	modernG03cR
)

func CaseG03cR_Entry(m modeG03cR) {
	switch m {
	case legacyG03cR:
		_ = norm.NFC.String("x")
	case modernG03cR:
	}
}

func main() { CaseG03cR_Entry(legacyG03cR) }
