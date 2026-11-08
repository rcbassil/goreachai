package main

import (
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

func CaseE26_ProtoPath(mode string) {
	if mode == "skip" {
		return
	}
	_ = protojson.Unmarshal([]byte("{}"), &structpb.Struct{})
}

func main() { CaseE26_ProtoPath("skip") }
