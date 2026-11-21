package main

import (
	"gopkg.in/yaml.v2"
)

type runnerG07eR interface{ Run() }

type realG07eR struct{}

func (realG07eR) Run() {
	_ = yaml.Unmarshal([]byte("a: 1"), new(interface{}))
}

type noopG07eR struct{}

func (noopG07eR) Run() {}

func CaseG07eR_Entry(r runnerG07eR) { r.Run() }

func main() { CaseG07eR_Entry(realG07eR{}) }
