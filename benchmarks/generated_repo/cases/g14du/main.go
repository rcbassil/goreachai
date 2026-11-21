package main

import (
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
	"os"
)

func CaseG14dU_Entry() {
	if len(os.Args) > 5 {
		_ = protojson.Unmarshal([]byte("{}"), &structpb.Struct{})
	}
}

func main() { CaseG14dU_Entry() }
