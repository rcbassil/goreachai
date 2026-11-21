package main

import (
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

type runnerG07dU interface{ Run() }

type realG07dU struct{}

func (realG07dU) Run() {
	_ = protojson.Unmarshal([]byte("{}"), &structpb.Struct{})
}

type noopG07dU struct{}

func (noopG07dU) Run() {}

func CaseG07dU_Entry(r runnerG07dU) { r.Run() }

func main() { CaseG07dU_Entry(noopG07dU{}) }
