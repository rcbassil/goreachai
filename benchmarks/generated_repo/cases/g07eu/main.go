package main

import (
	"gopkg.in/yaml.v2"
)

type runnerG07eU interface{ Run() }

type realG07eU struct{}

func (realG07eU) Run() {
	_ = yaml.Unmarshal([]byte("a: 1"), new(interface{}))
}

type noopG07eU struct{}

func (noopG07eU) Run() {}

func CaseG07eU_Entry(r runnerG07eU) { r.Run() }

func main() { CaseG07eU_Entry(noopG07eU{}) }
