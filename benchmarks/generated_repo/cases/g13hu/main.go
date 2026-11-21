package main

import (
	"github.com/tidwall/gjson"
)

func CaseG13hU_Entry() {
	var v interface{} = 42
	if _, ok := v.(string); ok {
		_ = gjson.Get("{}", "a")
	}
}

func main() { CaseG13hU_Entry() }
