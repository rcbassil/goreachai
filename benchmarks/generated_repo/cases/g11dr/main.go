package main

import (
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

var enabledG11dR bool

func init() { enabledG11dR = true }

func CaseG11dR_Entry() {
	if enabledG11dR {
		_ = protojson.Unmarshal([]byte("{}"), &structpb.Struct{})
	}
}

func main() { CaseG11dR_Entry() }
