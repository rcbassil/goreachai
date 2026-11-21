package main

import (
	"github.com/buger/jsonparser"
)

type modeG03fU int

const (
	legacyG03fU modeG03fU = iota
	modernG03fU
)

func CaseG03fU_Entry(m modeG03fU) {
	switch m {
	case legacyG03fU:
		_ = jsonparser.Delete([]byte(`{"a":1}`), "a")
	case modernG03fU:
	}
}

func main() { CaseG03fU_Entry(modernG03fU) }
