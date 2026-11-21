package main

import (
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

func CaseG16dR_Entry() {
	ch := make(chan int, 1)
	ch <- 1
	select {
	case <-ch:
		_ = protojson.Unmarshal([]byte("{}"), &structpb.Struct{})
	default:
	}
}

func main() { CaseG16dR_Entry() }
