package main

import (
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

func CaseG05dR_Entry() {
	x := 5
	if x*x > 0 {
		_ = protojson.Unmarshal([]byte("{}"), &structpb.Struct{})
	}
}

func main() { CaseG05dR_Entry() }
