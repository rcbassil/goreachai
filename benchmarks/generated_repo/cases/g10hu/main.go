package main

import (
	"github.com/tidwall/gjson"
)

func CaseG10hU_Entry() {
	table := []func(){
		func() {},
		func() {
			_ = gjson.Get("{}", "a")
		},
	}
	table[0]()
}

func main() { CaseG10hU_Entry() }
