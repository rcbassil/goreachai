package main

import (
	"github.com/buger/jsonparser"
	"os"
)

func CaseG14fR_Entry() {
	if len(os.Args) > 0 {
		_ = jsonparser.Delete([]byte(`{"a":1}`), "a")
	}
}

func main() { CaseG14fR_Entry() }
