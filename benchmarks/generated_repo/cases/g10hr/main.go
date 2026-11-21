package main

import (
	"github.com/tidwall/gjson"
)

func CaseG10hR_Entry() {
	table := []func(){
		func() {},
		func() {
			_ = gjson.Get("{}", "a")
		},
	}
	table[1]()
}

func main() { CaseG10hR_Entry() }
