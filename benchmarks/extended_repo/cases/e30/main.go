package main

import (
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

func CaseE30_ProtoPath() {
	var v any = "text"
	if _, ok := v.(int); ok {
		_ = protojson.Unmarshal([]byte("{}"), &structpb.Struct{})
	}
}

func main() { CaseE30_ProtoPath() }
