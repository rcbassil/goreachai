package main

import (
	"golang.org/x/net/idna"
)

type modeG03kU int

const (
	legacyG03kU modeG03kU = iota
	modernG03kU
)

func CaseG03kU_Entry(m modeG03kU) {
	switch m {
	case legacyG03kU:
		_, _ = idna.ToASCII("example.com")
	case modernG03kU:
	}
}

func main() { CaseG03kU_Entry(modernG03kU) }
