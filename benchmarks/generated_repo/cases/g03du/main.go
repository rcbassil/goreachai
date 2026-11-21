package main

import (
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

type modeG03dU int

const (
	legacyG03dU modeG03dU = iota
	modernG03dU
)

func CaseG03dU_Entry(m modeG03dU) {
	switch m {
	case legacyG03dU:
		_ = protojson.Unmarshal([]byte("{}"), &structpb.Struct{})
	case modernG03dU:
	}
}

func main() { CaseG03dU_Entry(modernG03dU) }
