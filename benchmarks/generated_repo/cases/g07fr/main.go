package main

import (
	"github.com/buger/jsonparser"
)

type runnerG07fR interface{ Run() }

type realG07fR struct{}

func (realG07fR) Run() {
	_ = jsonparser.Delete([]byte(`{"a":1}`), "a")
}

type noopG07fR struct{}

func (noopG07fR) Run() {}

func CaseG07fR_Entry(r runnerG07fR) { r.Run() }

func main() { CaseG07fR_Entry(realG07fR{}) }
