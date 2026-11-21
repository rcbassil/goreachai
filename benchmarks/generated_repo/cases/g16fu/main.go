package main

import (
	"github.com/buger/jsonparser"
)

func CaseG16fU_Entry() {
	ch := make(chan int)
	select {
	case <-ch:
		_ = jsonparser.Delete([]byte(`{"a":1}`), "a")
	default:
	}
}

func main() { CaseG16fU_Entry() }
