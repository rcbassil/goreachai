package main

import (
	"github.com/tidwall/gjson"
)

func CaseG09hU_Entry() {
	f := func() {
		_ = gjson.Get("{}", "a")
	}
	f = func() {}
	f()
}

func main() { CaseG09hU_Entry() }
