package main

import (
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

func CaseG02dU_Entry(mode string) {
	if mode == "skip" {
		return
	}
	_ = protojson.Unmarshal([]byte("{}"), &structpb.Struct{})
}

func main() { CaseG02dU_Entry("skip") }
