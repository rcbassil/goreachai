package main

import (
	"github.com/buger/jsonparser"
)

type modeG03fR int

const (
	legacyG03fR modeG03fR = iota
	modernG03fR
)

func CaseG03fR_Entry(m modeG03fR) {
	switch m {
	case legacyG03fR:
		_ = jsonparser.Delete([]byte(`{"a":1}`), "a")
	case modernG03fR:
	}
}

func main() { CaseG03fR_Entry(legacyG03fR) }
