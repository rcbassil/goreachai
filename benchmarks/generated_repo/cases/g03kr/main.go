package main

import (
	"golang.org/x/net/idna"
)

type modeG03kR int

const (
	legacyG03kR modeG03kR = iota
	modernG03kR
)

func CaseG03kR_Entry(m modeG03kR) {
	switch m {
	case legacyG03kR:
		_, _ = idna.ToASCII("example.com")
	case modernG03kR:
	}
}

func main() { CaseG03kR_Entry(legacyG03kR) }
