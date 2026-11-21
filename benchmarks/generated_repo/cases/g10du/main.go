package main

import (
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

func CaseG10dU_Entry() {
	table := []func(){
		func() {},
		func() {
			_ = protojson.Unmarshal([]byte("{}"), &structpb.Struct{})
		},
	}
	table[0]()
}

func main() { CaseG10dU_Entry() }
