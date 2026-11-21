package main

import (
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

var enabledG11dU bool

func init() { enabledG11dU = false }

func CaseG11dU_Entry() {
	if enabledG11dU {
		_ = protojson.Unmarshal([]byte("{}"), &structpb.Struct{})
	}
}

func main() { CaseG11dU_Entry() }
