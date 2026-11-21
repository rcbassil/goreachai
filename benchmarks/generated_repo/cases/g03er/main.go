package main

import (
	"gopkg.in/yaml.v2"
)

type modeG03eR int

const (
	legacyG03eR modeG03eR = iota
	modernG03eR
)

func CaseG03eR_Entry(m modeG03eR) {
	switch m {
	case legacyG03eR:
		_ = yaml.Unmarshal([]byte("a: 1"), new(interface{}))
	case modernG03eR:
	}
}

func main() { CaseG03eR_Entry(legacyG03eR) }
