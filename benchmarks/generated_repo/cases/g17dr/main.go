package main

import (
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

type callerG17dR interface{ Call() }

type yesG17dR struct{}

func (yesG17dR) Call() {
	_ = protojson.Unmarshal([]byte("{}"), &structpb.Struct{})
}

type noG17dR struct{}

func (noG17dR) Call() {}

func runG17dR[T callerG17dR](t T) { t.Call() }

func CaseG17dR_Entry() { runG17dR(yesG17dR{}) }

func main() { CaseG17dR_Entry() }
