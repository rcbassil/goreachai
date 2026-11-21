package main

import (
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

type runnerG07dR interface{ Run() }

type realG07dR struct{}

func (realG07dR) Run() {
	_ = protojson.Unmarshal([]byte("{}"), &structpb.Struct{})
}

type noopG07dR struct{}

func (noopG07dR) Run() {}

func CaseG07dR_Entry(r runnerG07dR) { r.Run() }

func main() { CaseG07dR_Entry(realG07dR{}) }
