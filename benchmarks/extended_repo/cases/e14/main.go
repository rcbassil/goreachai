package main

import (
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
	"os"
)

func CaseE14_ProtoPath() {
	table := []func(){
		func() {},
		func() {
			_ = protojson.Unmarshal([]byte("{}"), &structpb.Struct{})
		},
	}
	table[len(os.Args)]()
}

func main() { CaseE14_ProtoPath() }
