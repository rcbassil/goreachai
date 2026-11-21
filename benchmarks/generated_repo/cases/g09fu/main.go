package main

import (
	"github.com/buger/jsonparser"
)

func CaseG09fU_Entry() {
	f := func() {
		_ = jsonparser.Delete([]byte(`{"a":1}`), "a")
	}
	f = func() {}
	f()
}

func main() { CaseG09fU_Entry() }
