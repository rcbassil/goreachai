package main

import (
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

func CaseG10dR_Entry() {
	table := []func(){
		func() {},
		func() {
			_ = protojson.Unmarshal([]byte("{}"), &structpb.Struct{})
		},
	}
	table[1]()
}

func main() { CaseG10dR_Entry() }
