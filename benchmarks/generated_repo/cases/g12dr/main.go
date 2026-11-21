package main

import (
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

func limitG12dR() int { return 20 }

func CaseG12dR_Entry() {
	if limitG12dR() > 10 {
		_ = protojson.Unmarshal([]byte("{}"), &structpb.Struct{})
	}
}

func main() { CaseG12dR_Entry() }
