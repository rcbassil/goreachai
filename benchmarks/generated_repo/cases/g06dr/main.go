package main

import (
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

func CaseG06dR_Entry() {
	handlers := map[string]func(){
		"a": func() {
			_ = protojson.Unmarshal([]byte("{}"), &structpb.Struct{})
		},
		"b": func() {},
	}
	handlers["a"]()
}

func main() { CaseG06dR_Entry() }
