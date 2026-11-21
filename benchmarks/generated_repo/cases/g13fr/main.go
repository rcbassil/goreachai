package main

import (
	"github.com/buger/jsonparser"
)

func CaseG13fR_Entry() {
	var v interface{} = "x"
	if _, ok := v.(string); ok {
		_ = jsonparser.Delete([]byte(`{"a":1}`), "a")
	}
}

func main() { CaseG13fR_Entry() }
