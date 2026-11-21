package main

import (
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

type callerG17dU interface{ Call() }

type yesG17dU struct{}

func (yesG17dU) Call() {
	_ = protojson.Unmarshal([]byte("{}"), &structpb.Struct{})
}

type noG17dU struct{}

func (noG17dU) Call() {}

func runG17dU[T callerG17dU](t T) { t.Call() }

func CaseG17dU_Entry() { runG17dU(noG17dU{}) }

func main() { CaseG17dU_Entry() }
