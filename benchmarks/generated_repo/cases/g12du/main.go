package main

import (
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

func limitG12dU() int { return 5 }

func CaseG12dU_Entry() {
	if limitG12dU() > 10 {
		_ = protojson.Unmarshal([]byte("{}"), &structpb.Struct{})
	}
}

func main() { CaseG12dU_Entry() }
