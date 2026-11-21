package main

import (
	"github.com/buger/jsonparser"
)

func CaseG09fR_Entry() {
	f := func() {
		_ = jsonparser.Delete([]byte(`{"a":1}`), "a")
	}
	// f is called as it was defined
	f()
}

func main() { CaseG09fR_Entry() }
