package main

import (
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

func CaseG09dU_Entry() {
	f := func() {
		_ = protojson.Unmarshal([]byte("{}"), &structpb.Struct{})
	}
	f = func() {}
	f()
}

func main() { CaseG09dU_Entry() }
