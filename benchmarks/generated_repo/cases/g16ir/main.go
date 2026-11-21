package main

import (
	"github.com/microcosm-cc/bluemonday"
)

func CaseG16iR_Entry() {
	ch := make(chan int, 1)
	ch <- 1
	select {
	case <-ch:
		_ = bluemonday.UGCPolicy()
	default:
	}
}

func main() { CaseG16iR_Entry() }
