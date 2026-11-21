package main

import (
	"golang.org/x/text/unicode/norm"
)

type modeG03cU int

const (
	legacyG03cU modeG03cU = iota
	modernG03cU
)

func CaseG03cU_Entry(m modeG03cU) {
	switch m {
	case legacyG03cU:
		_ = norm.NFC.String("x")
	case modernG03cU:
	}
}

func main() { CaseG03cU_Entry(modernG03cU) }
