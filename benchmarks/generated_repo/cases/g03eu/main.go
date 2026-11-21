package main

import (
	"gopkg.in/yaml.v2"
)

type modeG03eU int

const (
	legacyG03eU modeG03eU = iota
	modernG03eU
)

func CaseG03eU_Entry(m modeG03eU) {
	switch m {
	case legacyG03eU:
		_ = yaml.Unmarshal([]byte("a: 1"), new(interface{}))
	case modernG03eU:
	}
}

func main() { CaseG03eU_Entry(modernG03eU) }
