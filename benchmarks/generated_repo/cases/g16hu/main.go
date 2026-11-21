package main

import (
	"github.com/tidwall/gjson"
)

func CaseG16hU_Entry() {
	ch := make(chan int)
	select {
	case <-ch:
		_ = gjson.Get("{}", "a")
	default:
	}
}

func main() { CaseG16hU_Entry() }
