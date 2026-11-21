package main

import (
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

func CaseG06dU_Entry() {
	handlers := map[string]func(){
		"a": func() {
			_ = protojson.Unmarshal([]byte("{}"), &structpb.Struct{})
		},
		"b": func() {},
	}
	handlers["b"]()
}

func main() { CaseG06dU_Entry() }
