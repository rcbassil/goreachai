package main

import (
	"gopkg.in/yaml.v2"
)

func CaseG16eU_Entry() {
	ch := make(chan int)
	select {
	case <-ch:
		_ = yaml.Unmarshal([]byte("a: 1"), new(interface{}))
	default:
	}
}

func main() { CaseG16eU_Entry() }
