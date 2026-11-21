package main

import (
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

const enabledG01dU = false

func CaseG01dU_Entry() {
	if enabledG01dU {
		_ = protojson.Unmarshal([]byte("{}"), &structpb.Struct{})
	}
}

func main() { CaseG01dU_Entry() }
