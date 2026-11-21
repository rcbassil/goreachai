package main

import (
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

func CaseG16dU_Entry() {
	ch := make(chan int)
	select {
	case <-ch:
		_ = protojson.Unmarshal([]byte("{}"), &structpb.Struct{})
	default:
	}
}

func main() { CaseG16dU_Entry() }
