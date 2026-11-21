package main

import (
	"github.com/tidwall/gjson"
)

func CaseG09hR_Entry() {
	f := func() {
		_ = gjson.Get("{}", "a")
	}
	// f is called as it was defined
	f()
}

func main() { CaseG09hR_Entry() }
