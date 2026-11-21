package main

import (
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

type modeG03dR int

const (
	legacyG03dR modeG03dR = iota
	modernG03dR
)

func CaseG03dR_Entry(m modeG03dR) {
	switch m {
	case legacyG03dR:
		_ = protojson.Unmarshal([]byte("{}"), &structpb.Struct{})
	case modernG03dR:
	}
}

func main() { CaseG03dR_Entry(legacyG03dR) }
