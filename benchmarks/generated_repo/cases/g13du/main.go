package main

import (
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

func CaseG13dU_Entry() {
	var v interface{} = 42
	if _, ok := v.(string); ok {
		_ = protojson.Unmarshal([]byte("{}"), &structpb.Struct{})
	}
}

func main() { CaseG13dU_Entry() }
