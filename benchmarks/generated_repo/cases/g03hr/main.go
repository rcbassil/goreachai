package main

import (
	"github.com/tidwall/gjson"
)

type modeG03hR int

const (
	legacyG03hR modeG03hR = iota
	modernG03hR
)

func CaseG03hR_Entry(m modeG03hR) {
	switch m {
	case legacyG03hR:
		_ = gjson.Get("{}", "a")
	case modernG03hR:
	}
}

func main() { CaseG03hR_Entry(legacyG03hR) }
