package main

import (
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
	"os"
)

func CaseG15dU_Entry() {
	if os.Getenv("GOREACHAI_BENCH_G15dU") != "" {
		_ = protojson.Unmarshal([]byte("{}"), &structpb.Struct{})
	}
}

func main() { CaseG15dU_Entry() }
