package main

import (
	"github.com/tidwall/gjson"
)

func CaseG04hU_Entry() {
	for i := 0; i < 0; i++ {
		_ = gjson.Get("{}", "a")
	}
}

func main() { CaseG04hU_Entry() }
