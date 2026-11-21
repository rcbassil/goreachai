package main

import (
	"github.com/microcosm-cc/bluemonday"
)

func CaseG16iU_Entry() {
	ch := make(chan int)
	select {
	case <-ch:
		_ = bluemonday.UGCPolicy()
	default:
	}
}

func main() { CaseG16iU_Entry() }
