package main

import (
	"github.com/microcosm-cc/bluemonday"
)

type modeG03iU int

const (
	legacyG03iU modeG03iU = iota
	modernG03iU
)

func CaseG03iU_Entry(m modeG03iU) {
	switch m {
	case legacyG03iU:
		_ = bluemonday.UGCPolicy()
	case modernG03iU:
	}
}

func main() { CaseG03iU_Entry(modernG03iU) }
