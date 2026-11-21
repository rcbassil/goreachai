package main

import (
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

func CaseG02dR_Entry(mode string) {
	if mode == "skip" {
		return
	}
	_ = protojson.Unmarshal([]byte("{}"), &structpb.Struct{})
}

func main() { CaseG02dR_Entry("run") }
