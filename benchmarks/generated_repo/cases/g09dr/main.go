package main

import (
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

func CaseG09dR_Entry() {
	f := func() {
		_ = protojson.Unmarshal([]byte("{}"), &structpb.Struct{})
	}
	// f is called as it was defined
	f()
}

func main() { CaseG09dR_Entry() }
