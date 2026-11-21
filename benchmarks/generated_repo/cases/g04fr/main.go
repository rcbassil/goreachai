package main

import (
	"github.com/buger/jsonparser"
)

func CaseG04fR_Entry() {
	for i := 0; i < 1; i++ {
		_ = jsonparser.Delete([]byte(`{"a":1}`), "a")
	}
}

func main() { CaseG04fR_Entry() }
