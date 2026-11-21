package main

import (
	"github.com/buger/jsonparser"
)

func CaseG16fR_Entry() {
	ch := make(chan int, 1)
	ch <- 1
	select {
	case <-ch:
		_ = jsonparser.Delete([]byte(`{"a":1}`), "a")
	default:
	}
}

func main() { CaseG16fR_Entry() }
