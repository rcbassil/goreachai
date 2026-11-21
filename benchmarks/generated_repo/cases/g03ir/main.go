package main

import (
	"github.com/microcosm-cc/bluemonday"
)

type modeG03iR int

const (
	legacyG03iR modeG03iR = iota
	modernG03iR
)

func CaseG03iR_Entry(m modeG03iR) {
	switch m {
	case legacyG03iR:
		_ = bluemonday.UGCPolicy()
	case modernG03iR:
	}
}

func main() { CaseG03iR_Entry(legacyG03iR) }
