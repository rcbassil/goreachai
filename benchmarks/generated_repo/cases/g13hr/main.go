package main

import (
	"github.com/tidwall/gjson"
)

func CaseG13hR_Entry() {
	var v interface{} = "x"
	if _, ok := v.(string); ok {
		_ = gjson.Get("{}", "a")
	}
}

func main() { CaseG13hR_Entry() }
