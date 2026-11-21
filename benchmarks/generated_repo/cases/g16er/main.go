package main

import (
	"gopkg.in/yaml.v2"
)

func CaseG16eR_Entry() {
	ch := make(chan int, 1)
	ch <- 1
	select {
	case <-ch:
		_ = yaml.Unmarshal([]byte("a: 1"), new(interface{}))
	default:
	}
}

func main() { CaseG16eR_Entry() }
