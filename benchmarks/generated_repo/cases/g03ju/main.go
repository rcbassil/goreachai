package main

import (
	jose "github.com/go-jose/go-jose/v3"
)

type modeG03jU int

const (
	legacyG03jU modeG03jU = iota
	modernG03jU
)

func CaseG03jU_Entry(m modeG03jU) {
	switch m {
	case legacyG03jU:
		_, _ = jose.ParseSigned("a.b.c")
	case modernG03jU:
	}
}

func main() { CaseG03jU_Entry(modernG03jU) }
