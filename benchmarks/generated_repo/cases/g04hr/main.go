package main

import (
	"github.com/tidwall/gjson"
)

func CaseG04hR_Entry() {
	for i := 0; i < 1; i++ {
		_ = gjson.Get("{}", "a")
	}
}

func main() { CaseG04hR_Entry() }
