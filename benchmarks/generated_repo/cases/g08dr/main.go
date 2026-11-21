package main

import (
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

const earlyG08dR = false

func CaseG08dR_Entry() {
	if earlyG08dR {
		return
	}
	defer func() {
		_ = recover()
		_ = protojson.Unmarshal([]byte("{}"), &structpb.Struct{})
	}()
	panic("stop")
}

func main() { CaseG08dR_Entry() }
