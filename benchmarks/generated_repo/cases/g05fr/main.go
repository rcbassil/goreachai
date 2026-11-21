package main

import (
	"github.com/buger/jsonparser"
)

func CaseG05fR_Entry() {
	x := 5
	if x*x > 0 {
		_ = jsonparser.Delete([]byte(`{"a":1}`), "a")
	}
}

func main() { CaseG05fR_Entry() }
