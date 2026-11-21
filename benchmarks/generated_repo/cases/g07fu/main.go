package main

import (
	"github.com/buger/jsonparser"
)

type runnerG07fU interface{ Run() }

type realG07fU struct{}

func (realG07fU) Run() {
	_ = jsonparser.Delete([]byte(`{"a":1}`), "a")
}

type noopG07fU struct{}

func (noopG07fU) Run() {}

func CaseG07fU_Entry(r runnerG07fU) { r.Run() }

func main() { CaseG07fU_Entry(noopG07fU{}) }
