package main

import (
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

const earlyG08dU = true

func CaseG08dU_Entry() {
	if earlyG08dU {
		return
	}
	defer func() {
		_ = recover()
		_ = protojson.Unmarshal([]byte("{}"), &structpb.Struct{})
	}()
	panic("stop")
}

func main() { CaseG08dU_Entry() }
