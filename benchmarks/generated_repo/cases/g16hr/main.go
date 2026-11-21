package main

import (
	"github.com/tidwall/gjson"
)

func CaseG16hR_Entry() {
	ch := make(chan int, 1)
	ch <- 1
	select {
	case <-ch:
		_ = gjson.Get("{}", "a")
	default:
	}
}

func main() { CaseG16hR_Entry() }
