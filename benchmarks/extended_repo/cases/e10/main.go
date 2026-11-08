package main

import (
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

func CaseE10_ProtoPath() {
	fn := func() {
		_ = protojson.Unmarshal([]byte("{}"), &structpb.Struct{})
	}
	fn = func() {}
	fn()
}

func main() { CaseE10_ProtoPath() }
