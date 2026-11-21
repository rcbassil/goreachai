package main

import (
	"github.com/tidwall/gjson"
)

type modeG03hU int

const (
	legacyG03hU modeG03hU = iota
	modernG03hU
)

func CaseG03hU_Entry(m modeG03hU) {
	switch m {
	case legacyG03hU:
		_ = gjson.Get("{}", "a")
	case modernG03hU:
	}
}

func main() { CaseG03hU_Entry(modernG03hU) }
