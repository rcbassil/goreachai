package main

import (
	"github.com/buger/jsonparser"
)

func CaseG13fU_Entry() {
	var v interface{} = 42
	if _, ok := v.(string); ok {
		_ = jsonparser.Delete([]byte(`{"a":1}`), "a")
	}
}

func main() { CaseG13fU_Entry() }
