package main

import (
	jose "github.com/go-jose/go-jose/v3"
)

type modeG03jR int

const (
	legacyG03jR modeG03jR = iota
	modernG03jR
)

func CaseG03jR_Entry(m modeG03jR) {
	switch m {
	case legacyG03jR:
		_, _ = jose.ParseSigned("a.b.c")
	case modernG03jR:
	}
}

func main() { CaseG03jR_Entry(legacyG03jR) }
